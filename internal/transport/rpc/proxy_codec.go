package rpc

import (
	"fmt"
	"sync"

	proxy "github.com/SuzukiHonoka/spaceship/v2/internal/transport/rpc/proto"
	"google.golang.org/grpc/encoding"
	"google.golang.org/grpc/mem"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/protoadapt"
)

// proxyCodec is a wire-compatible replacement for the default protobuf CodecV2
// specialized for the Proxy stream hot path.
//
// The default codec's Unmarshal materializes the frame and then
// proto.Unmarshal copies every bytes field again (consumeBytes). For a tunnel
// that is almost entirely length-delimited payload chunks, that second copy
// dominates allocations. This codec:
//
//   - marshals payload-only ProxySRC/ProxyDST messages with a hand-rolled
//     protobuf envelope (identical on the wire to proto.Marshal). When the
//     forwarder offered a pooled buffer via OfferPayloadBuffer, the header is
//     written into a reserved prefix and the buffer is adopted with no copy;
//   - unmarshals those messages into a message registered with
//     RetainPayloadViews by retaining a refcounted view into the gRPC receive
//     buffer, avoiding the protobuf bytes-field copy. Messages split across
//     receive buffers still require one coalescing copy. ReleaseMessageBuffers
//     must be called when
//     that message is retired so the view and the registration are freed.
//     Messages that were not registered (for example the fresh message the
//     generated Recv allocates per call) take the copying path, so they never
//     pin a receive buffer that nothing would release.
//
// Non-payload messages (handshake headers, DNS, status-only EOF/Error) fall
// through to the standard protobuf implementation.
type proxyCodec struct{}

func (proxyCodec) Name() string { return "proto" }

func (c proxyCodec) Marshal(v any) (mem.BufferSlice, error) {
	switch m := v.(type) {
	case *proxy.ProxySRC:
		if m != nil {
			if p, ok := m.HeaderOrPayload.(*proxy.ProxySRC_Payload); ok && p != nil {
				return marshalBytesField(m, srcPayloadTag, p.Payload)
			}
		}
	case *proxy.ProxyDST:
		if m != nil {
			if m.Status == proxy.ProxyStatus_Session {
				if p, ok := m.HeaderOrPayload.(*proxy.ProxyDST_Payload); ok && p != nil {
					return marshalBytesField(m, dstPayloadTag, p.Payload)
				}
			}
			if m.HeaderOrPayload == nil &&
				(m.Status == proxy.ProxyStatus_EOF || m.Status == proxy.ProxyStatus_Error) {
				if frame, ok := marshalStatusOnly(m.Status); ok {
					return frame, nil
				}
			}
		}
	case *proxy.DnsExchangeRequest:
		if m != nil {
			if frame, ok := marshalDNSExchangeRequest(m); ok {
				return frame, nil
			}
		}
	case *proxy.DnsExchangeResponse:
		if m != nil {
			if len(m.WireResponse) == 0 {
				return nil, nil
			}
			return marshalRawBytesField(dnsWireTag, m.WireResponse), nil
		}
	}
	return marshalProto(v)
}

func (c proxyCodec) Unmarshal(data mem.BufferSlice, v any) error {
	switch m := v.(type) {
	case *proxy.ProxySRC:
		return unmarshalProxySRC(data, m)
	case *proxy.ProxyDST:
		return unmarshalProxyDST(data, m)
	case *proxy.DnsExchangeRequest:
		return unmarshalDNSExchangeRequest(data, m)
	case *proxy.DnsExchangeResponse:
		return unmarshalDNSExchangeResponse(data, m)
	default:
		return unmarshalProto(data, v)
	}
}

// Protobuf tags (field number << 3 | wire type) the hot path encodes by hand.
const (
	srcPayloadTag   byte = 2<<3 | 2 // ProxySRC.payload, length-delimited
	dstPayloadTag   byte = 3<<3 | 2 // ProxyDST.payload, length-delimited
	dstStatusTag    byte = 1 << 3   // ProxyDST.status, varint (wire type 0)
	dnsWireTag      byte = 1<<3 | 2 // DnsExchangeRequest.wire_query / DnsExchangeResponse.wire_response
	dnsNetworkTag   byte = 2 << 3   // DnsExchangeRequest.network, varint
	dnsBlockIPv6Tag byte = 3 << 3   // DnsExchangeRequest.block_ipv6, varint
)

// maxProtobufBytesHeader is tag (1) + max uvarint length prefix. Reserved at
// the front of each offered buffer so Marshal can write the protobuf envelope
// in place and hand off a single Buffer with no payload copy and no header alloc.
const maxProtobufBytesHeader = 1 + 10

// offeredPayload is a pooled buffer the forwarder filled and is willing to
// transfer to Marshal. Keyed by the *ProxySRC / *ProxyDST message pointer so
// a long-lived stream reuses one sync.Map entry (no per-chunk alloc).
//
// Layout of *buf: [maxProtobufBytesHeader bytes reserved | payload...]
type offeredPayload struct {
	buf        *[]byte
	pool       mem.BufferPool
	payloadLen int
}

var (
	offeredPayloads sync.Map // *proxy.ProxySRC | *proxy.ProxyDST -> *offeredPayload
	offerPool       = sync.Pool{New: func() any { return new(offeredPayload) }}
)

// AcquirePayloadBuffer returns a pooled buffer sized for a transport-buffer
// read with room at the front for an in-place protobuf bytes-field header.
// Read into the returned slice; then OfferPayloadBuffer(msg, buf, n, pool).
func AcquirePayloadBuffer(pool mem.BufferPool, readSize int) (buf *[]byte, read []byte) {
	buf = pool.Get(readSize + maxProtobufBytesHeader)
	b := *buf
	// Ensure length covers the reserved prefix + full read window.
	if cap(b) < readSize+maxProtobufBytesHeader {
		// Defensive: pool returned an undersized buffer.
		b = make([]byte, readSize+maxProtobufBytesHeader)
		*buf = b
	} else {
		b = b[:readSize+maxProtobufBytesHeader]
		*buf = b
	}
	read = b[maxProtobufBytesHeader:]
	return buf, read
}

// OfferPayloadBuffer registers buf (from AcquirePayloadBuffer) as the
// detachable backing store for the next Marshal of msg. n is how many payload
// bytes were written into the read region.
func OfferPayloadBuffer(msg any, buf *[]byte, n int, pool mem.BufferPool) {
	if msg == nil || buf == nil || pool == nil || n < 0 {
		return
	}
	if v, ok := offeredPayloads.Load(msg); ok {
		o := v.(*offeredPayload)
		if o.buf != nil {
			o.pool.Put(o.buf)
		}
		*o = offeredPayload{buf: buf, pool: pool, payloadLen: n}
		return
	}
	o := offerPool.Get().(*offeredPayload)
	*o = offeredPayload{buf: buf, pool: pool, payloadLen: n}
	if actual, loaded := offeredPayloads.LoadOrStore(msg, o); loaded {
		offerPool.Put(o)
		exist := actual.(*offeredPayload)
		if exist.buf != nil {
			exist.pool.Put(exist.buf)
		}
		*exist = offeredPayload{buf: buf, pool: pool, payloadLen: n}
	}
}

// DiscardPayloadBuffer drops a previously offered buffer without transferring
// ownership (e.g. Send failed before Marshal ran, or Marshal took the copy path).
func DiscardPayloadBuffer(msg any) {
	if msg == nil {
		return
	}
	if v, ok := offeredPayloads.Load(msg); ok {
		o := v.(*offeredPayload)
		if o.buf != nil {
			o.pool.Put(o.buf)
		}
		*o = offeredPayload{}
	}
}

// clearOfferedPayload removes the map entry for msg (stream teardown).
func clearOfferedPayload(msg any) {
	if msg == nil {
		return
	}
	if v, ok := offeredPayloads.LoadAndDelete(msg); ok {
		o := v.(*offeredPayload)
		if o.buf != nil {
			o.pool.Put(o.buf)
		}
		*o = offeredPayload{}
		offerPool.Put(o)
	}
}

// takeOfferedFrame adopts the offered buffer, writing the protobuf bytes-field
// header into the reserved prefix. data must alias the payload region.
func takeOfferedFrame(msg any, tag byte, data []byte) (mem.BufferSlice, bool) {
	if msg == nil {
		return nil, false
	}
	v, ok := offeredPayloads.Load(msg)
	if !ok {
		return nil, false
	}
	o := v.(*offeredPayload)
	if o.buf == nil || o.payloadLen != len(data) {
		return nil, false
	}
	b := *o.buf
	if cap(b) < maxProtobufBytesHeader+o.payloadLen {
		return nil, false
	}
	payload := b[maxProtobufBytesHeader : maxProtobufBytesHeader+o.payloadLen]
	// Forwarders never offer an empty read, and an empty payload has no
	// element whose address could prove it aliases the offered buffer.
	if len(data) == 0 || &payload[0] != &data[0] {
		return nil, false
	}

	n := o.payloadLen
	varintLen := uvarintSize(lengthPrefix(n))
	hdrSize := 1 + varintLen
	start := maxProtobufBytesHeader - hdrSize
	b[start] = tag
	putUvarint(b[start+1:], lengthPrefix(n))

	buf, pool := o.buf, o.pool
	*o = offeredPayload{}
	// Keep *buf rooted at the allocation base so pool.Put stays valid; expose
	// the framed region through a refcounted Slice view.
	*buf = b[:maxProtobufBytesHeader+n]
	full := mem.NewBuffer(buf, pool)
	view := full.Slice(start, maxProtobufBytesHeader+n)
	full.Free()
	return mem.BufferSlice{view}, true
}

// heldBuffers maps each message registered with RetainPayloadViews to the
// receive-buffer view its Payload field currently aliases.
var heldBuffers sync.Map // *proxy.ProxySRC | *proxy.ProxyDST -> *heldView

// heldView is owned by the single goroutine that receives into its message,
// which is also the goroutine that eventually calls ReleaseMessageBuffers, so
// buf needs no further synchronization.
type heldView struct {
	buf mem.Buffer
}

// replace installs view (which may be nil) and frees the view it supersedes.
func (h *heldView) replace(view mem.Buffer) {
	old := h.buf
	h.buf = view
	if old != nil {
		old.Free()
	}
}

// RetainPayloadViews opts m into zero-copy receive. Unmarshal into m then
// aliases its payload to the gRPC receive buffer instead of copying it; the
// view stays valid only until the next Unmarshal into m or until
// ReleaseMessageBuffers(m), which the caller must defer. Register only a
// message that one goroutine reuses for a whole stream, and finish with each
// payload before receiving the next.
func RetainPayloadViews(m any) {
	if m == nil {
		return
	}
	heldBuffers.LoadOrStore(m, &heldView{})
}

// ReleaseMessageBuffers frees any receive-buffer view retained for m, ends its
// RetainPayloadViews registration, and drops any pending marshal offer. Call
// when a long-lived message is about to be discarded (stream exit).
func ReleaseMessageBuffers(m any) {
	if m == nil {
		return
	}
	if v, ok := heldBuffers.LoadAndDelete(m); ok {
		v.(*heldView).replace(nil)
	}
	clearOfferedPayload(m)
}

func retainedView(m any) *heldView {
	if v, ok := heldBuffers.Load(m); ok {
		return v.(*heldView)
	}
	return nil
}

func marshalBytesField(msg any, tag byte, payload []byte) (mem.BufferSlice, error) {
	if frame, ok := takeOfferedFrame(msg, tag, payload); ok {
		return frame, nil
	}
	return marshalRawBytesField(tag, payload), nil
}

func marshalRawBytesField(tag byte, payload []byte) mem.BufferSlice {
	varintLen := uvarintSize(lengthPrefix(len(payload)))
	hdrSize := 1 + varintLen
	size := hdrSize + len(payload)
	if mem.IsBelowBufferPoolingThreshold(size) {
		out := make([]byte, size)
		out[0] = tag
		putUvarint(out[1:], lengthPrefix(len(payload)))
		copy(out[hdrSize:], payload)
		return mem.BufferSlice{mem.SliceBuffer(out)}
	}

	pool := BufferPool()
	buf := pool.Get(size)
	b := (*buf)[:size]
	b[0] = tag
	putUvarint(b[1:], lengthPrefix(len(payload)))
	copy(b[hdrSize:], payload)
	*buf = b
	return mem.BufferSlice{mem.NewBuffer(buf, pool)}
}

// marshalStatusOnly encodes a message whose only field is its status. It
// reports false for a value that does not fit a single-byte varint, which the
// caller then leaves to the generic encoder.
func marshalStatusOnly(status proxy.ProxyStatus) (mem.BufferSlice, bool) {
	if status < 0 || status >= 0x80 {
		return nil, false
	}
	out := []byte{dstStatusTag, byte(status)} // #nosec G115 -- bounded to 0..0x7f above
	return mem.BufferSlice{mem.SliceBuffer(out)}, true
}

func unmarshalProxySRC(data mem.BufferSlice, m *proxy.ProxySRC) error {
	held := retainedView(m)
	if held != nil {
		if payload, view, ok := tryPayloadView(data, srcPayloadTag); ok {
			setSRCPayloadView(m, payload)
			held.replace(view)
			return nil
		}
	}

	raw, free := frameBytes(data)
	if free != nil {
		defer free()
	}
	if held == nil {
		if start, end, ok := soleBytesFieldRange(raw, srcPayloadTag); ok {
			m.Reset()
			payload := make([]byte, end-start)
			copy(payload, raw[start:end])
			setSRCPayloadView(m, payload)
			return nil
		}
	}
	clearSRC(m)
	if held != nil {
		// m no longer aliases the previous view, so it can be returned now.
		held.replace(nil)
	}
	return proto.Unmarshal(raw, m)
}

func unmarshalProxyDST(data mem.BufferSlice, m *proxy.ProxyDST) error {
	held := retainedView(m)
	if held != nil {
		if payload, view, ok := tryPayloadView(data, dstPayloadTag); ok {
			m.Status = proxy.ProxyStatus_Session
			setDSTPayloadView(m, payload)
			held.replace(view)
			return nil
		}
	}

	raw, free := frameBytes(data)
	if free != nil {
		defer free()
	}
	if held == nil {
		if start, end, ok := soleBytesFieldRange(raw, dstPayloadTag); ok {
			m.Reset()
			m.Status = proxy.ProxyStatus_Session
			payload := make([]byte, end-start)
			copy(payload, raw[start:end])
			setDSTPayloadView(m, payload)
			return nil
		}
	}
	clearDST(m)
	if held != nil {
		// m no longer aliases the previous view, so it can be returned now.
		held.replace(nil)
	}
	return proto.Unmarshal(raw, m)
}

func marshalDNSExchangeRequest(m *proxy.DnsExchangeRequest) (mem.BufferSlice, bool) {
	if m == nil || m.Network < 0 || m.Network >= 0x80 {
		return nil, false
	}
	size := 0
	if len(m.WireQuery) > 0 {
		size += 1 + uvarintSize(lengthPrefix(len(m.WireQuery))) + len(m.WireQuery)
	}
	if m.Network != 0 {
		size += 2
	}
	if m.BlockIpv6 {
		size += 2
	}
	if size == 0 {
		return nil, true
	}
	writeInto := func(dst []byte) {
		pos := 0
		if len(m.WireQuery) > 0 {
			dst[pos] = dnsWireTag
			pos++
			pos += putUvarint(dst[pos:], lengthPrefix(len(m.WireQuery)))
			pos += copy(dst[pos:], m.WireQuery)
		}
		if m.Network != 0 {
			dst[pos] = dnsNetworkTag
			dst[pos+1] = byte(m.Network) // #nosec G115 -- bounded to 0..0x7f above
			pos += 2
		}
		if m.BlockIpv6 {
			dst[pos] = dnsBlockIPv6Tag
			dst[pos+1] = 1
		}
	}
	if mem.IsBelowBufferPoolingThreshold(size) {
		out := make([]byte, size)
		writeInto(out)
		return mem.BufferSlice{mem.SliceBuffer(out)}, true
	}
	pool := BufferPool()
	buf := pool.Get(size)
	b := (*buf)[:size]
	writeInto(b)
	*buf = b
	return mem.BufferSlice{mem.NewBuffer(buf, pool)}, true
}

func unmarshalDNSExchangeRequest(data mem.BufferSlice, m *proxy.DnsExchangeRequest) error {
	raw, free := frameBytes(data)
	if free != nil {
		defer free()
	}
	m.Reset()
	var (
		wireSlice []byte
		hasWire   bool
		network   proxy.Network
		blockIPv6 bool
	)
	for pos := 0; pos < len(raw); {
		tag := raw[pos]
		pos++
		switch tag {
		case dnsWireTag:
			length, n := consumeUvarint(raw[pos:])
			if n <= 0 || length > lengthPrefix(len(raw)-pos-n) {
				return proto.Unmarshal(raw, m)
			}
			pos += n
			end := pos + int(length) // #nosec G115 -- bounded by len(raw) above
			wireSlice = raw[pos:end]
			hasWire = true
			pos = end
		case dnsNetworkTag:
			val, n := consumeUvarint(raw[pos:])
			if n <= 0 || val > 0x7fffffff {
				return proto.Unmarshal(raw, m)
			}
			network = proxy.Network(int32(val)) // #nosec G115 -- bounded to int32 range above
			pos += n
		case dnsBlockIPv6Tag:
			val, n := consumeUvarint(raw[pos:])
			if n <= 0 {
				return proto.Unmarshal(raw, m)
			}
			blockIPv6 = val != 0
			pos += n
		default:
			return proto.Unmarshal(raw, m)
		}
	}
	if hasWire {
		copied := make([]byte, len(wireSlice))
		copy(copied, wireSlice)
		m.WireQuery = copied
	}
	m.Network = network
	m.BlockIpv6 = blockIPv6
	return nil
}

func unmarshalDNSExchangeResponse(data mem.BufferSlice, m *proxy.DnsExchangeResponse) error {
	raw, free := frameBytes(data)
	if free != nil {
		defer free()
	}
	m.Reset()
	if len(raw) == 0 {
		return nil
	}
	if start, end, ok := soleBytesFieldRange(raw, dnsWireTag); ok {
		payload := make([]byte, end-start)
		copy(payload, raw[start:end])
		m.WireResponse = payload
		return nil
	}
	return proto.Unmarshal(raw, m)
}

// tryPayloadView returns the sole bytes field and a refcounted buffer keeping
// that payload alive. The retained buffer may also contain the envelope; only
// payload is exposed to the caller. Free view via heldView.replace or
// ReleaseMessageBuffers after it is done aliasing payload.
func tryPayloadView(data mem.BufferSlice, tag byte) (payload []byte, view mem.Buffer, ok bool) {
	if len(data) == 0 {
		return nil, nil, false
	}

	var frame mem.Buffer
	var freeFrame func()
	if len(data) == 1 {
		frame = data[0]
	} else {
		frame = data.MaterializeToBuffer(BufferPool())
		freeFrame = frame.Free
	}

	raw := frame.ReadOnlyData()
	start, end, ok := soleBytesFieldRange(raw, tag)
	if !ok {
		if freeFrame != nil {
			freeFrame()
		}
		return nil, nil, false
	}

	// Keep the frame itself alive and expose only its payload through the byte
	// slice. Slice would allocate another interface-backed wrapper for small
	// (unpooled) frames, and obtain a second pooled wrapper for larger ones.
	// Both approaches retain the same backing storage; no extra view is needed.
	frame.Ref()
	payload = raw[start:end]
	if freeFrame != nil {
		freeFrame()
	}
	return payload, frame, true
}

// frameBytes returns a contiguous view of the gRPC frame. The common case is a
// single pooled buffer — we read it in place and avoid Materialize's extra copy.
// When the frame is split, MaterializeToBuffer coalesces it; free must be called
// before returning from Unmarshal (after any copyInto into the message).
func frameBytes(data mem.BufferSlice) (raw []byte, free func()) {
	if len(data) == 1 {
		return data[0].ReadOnlyData(), nil
	}
	buf := data.MaterializeToBuffer(BufferPool())
	return buf.ReadOnlyData(), buf.Free
}

// soleBytesFieldRange reports whether raw is exactly one length-delimited
// field with the given tag, returning the bounds of its contents.
func soleBytesFieldRange(raw []byte, tag byte) (start, end int, ok bool) {
	if len(raw) == 0 || raw[0] != tag {
		return 0, 0, false
	}
	length, n := consumeUvarint(raw[1:])
	if n <= 0 {
		return 0, 0, false
	}
	start = 1 + n
	// Compare in uint64 so a length that does not fit int, notably on 32-bit
	// platforms, can never wrap around to match the frame size.
	if length != lengthPrefix(len(raw)-start) {
		return 0, 0, false
	}
	return start, len(raw), true
}

func setSRCPayloadView(m *proxy.ProxySRC, src []byte) {
	p, _ := m.HeaderOrPayload.(*proxy.ProxySRC_Payload)
	if p == nil {
		p = &proxy.ProxySRC_Payload{}
		m.HeaderOrPayload = p
	}
	p.Payload = src
}

func setDSTPayloadView(m *proxy.ProxyDST, src []byte) {
	p, _ := m.HeaderOrPayload.(*proxy.ProxyDST_Payload)
	if p == nil {
		p = &proxy.ProxyDST_Payload{}
		m.HeaderOrPayload = p
	}
	p.Payload = src
}

func clearSRC(m *proxy.ProxySRC) {
	m.Reset()
}

func clearDST(m *proxy.ProxyDST) {
	m.Reset()
}

func marshalProto(v any) (mem.BufferSlice, error) {
	vv := messageV2Of(v)
	if vv == nil {
		return nil, fmt.Errorf("proxy codec: marshal: message is %T, want proto.Message", v)
	}
	size := proto.Size(vv)
	opts := proto.MarshalOptions{UseCachedSize: true}
	if mem.IsBelowBufferPoolingThreshold(size) {
		buf, err := opts.Marshal(vv)
		if err != nil {
			return nil, err
		}
		return mem.BufferSlice{mem.SliceBuffer(buf)}, nil
	}
	pool := BufferPool()
	buf := pool.Get(size)
	if _, err := opts.MarshalAppend((*buf)[:0], vv); err != nil {
		pool.Put(buf)
		return nil, err
	}
	return mem.BufferSlice{mem.NewBuffer(buf, pool)}, nil
}

func unmarshalProto(data mem.BufferSlice, v any) error {
	vv := messageV2Of(v)
	if vv == nil {
		return fmt.Errorf("proxy codec: unmarshal: message is %T, want proto.Message", v)
	}
	buf := data.MaterializeToBuffer(BufferPool())
	defer buf.Free()
	return proto.Unmarshal(buf.ReadOnlyData(), vv)
}

func messageV2Of(v any) proto.Message {
	switch v := v.(type) {
	case protoadapt.MessageV1:
		return protoadapt.MessageV2Of(v)
	case protoadapt.MessageV2:
		return v
	default:
		return nil
	}
}

// lengthPrefix converts a slice length or byte count, which is never
// negative, to its uvarint encoding value.
func lengthPrefix(n int) uint64 {
	return uint64(n) // #nosec G115 -- callers pass lengths, which are non-negative
}

func uvarintSize(x uint64) int {
	n := 1
	for x >= 0x80 {
		x >>= 7
		n++
	}
	return n
}

func putUvarint(b []byte, x uint64) int {
	i := 0
	for x >= 0x80 {
		b[i] = byte(x) | 0x80
		x >>= 7
		i++
	}
	b[i] = byte(x)
	return i + 1
}

func consumeUvarint(b []byte) (uint64, int) {
	var x uint64
	var s uint
	for i, c := range b {
		if i == 10 {
			return 0, -1
		}
		if c < 0x80 {
			if i == 9 && c > 1 {
				return 0, -1
			}
			return x | uint64(c)<<s, i + 1
		}
		x |= uint64(c&0x7f) << s
		s += 7
	}
	return 0, -1
}

// Codec returns the Proxy codec. Carriers other than gRPC frame the same
// protobuf messages with it so offered and retained payload buffers keep the
// gRPC path's ownership rules.
func Codec() encoding.CodecV2 { return proxyCodec{} }

// Ensure proxyCodec satisfies the interface at compile time.
var _ encoding.CodecV2 = proxyCodec{}

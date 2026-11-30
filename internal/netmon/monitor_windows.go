//go:build windows

package netmon

import (
	"encoding/binary"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	iphlpapiDLL     = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetBestIf   = iphlpapiDLL.NewProc("GetBestInterface")
	procGetBestIfEx = iphlpapiDLL.NewProc("GetBestInterfaceEx")
)

type windowsMonitor struct {
	excludeTUN string
	mu         sync.Mutex
	current    DefaultInterface
	stopCh     chan struct{}
	closeOnce  sync.Once
	wg         sync.WaitGroup
}

func newPlatformMonitor(excludeTUN string) (Monitor, error) {
	return &windowsMonitor{
		excludeTUN: excludeTUN,
		stopCh:     make(chan struct{}),
	}, nil
}

func (m *windowsMonitor) Current() (DefaultInterface, error) {
	return detectWindowsDefaultInterface(m.excludeTUN)
}

func (m *windowsMonitor) Start(onChange func(DefaultInterface)) error {
	if cur, err := m.Current(); err == nil {
		m.mu.Lock()
		m.current = cur
		m.mu.Unlock()
	}
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		ticker := time.NewTicker(3 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-m.stopCh:
				return
			case <-ticker.C:
				next, err := m.Current()
				if err != nil {
					continue
				}
				m.mu.Lock()
				changed := !m.current.Equal(next)
				if changed {
					m.current = next
				}
				m.mu.Unlock()
				if changed && onChange != nil {
					onChange(next)
				}
			}
		}
	}()
	return nil
}

func (m *windowsMonitor) Close() error {
	m.closeOnce.Do(func() {
		close(m.stopCh)
		m.wg.Wait()
	})
	return nil
}

func detectWindowsDefaultInterface(excludeTUN string) (DefaultInterface, error) {
	// Query best interface toward 1.1.1.1 (0x01010101).
	destIP := [4]byte{1, 1, 1, 1}
	destUint := binary.LittleEndian.Uint32(destIP[:])
	var ifIdx uint32
	r0, _, _ := syscall.SyscallN(
		procGetBestIf.Addr(),
		uintptr(destUint),
		uintptr(unsafe.Pointer(&ifIdx)),
	)
	if r0 == 0 && ifIdx != 0 {
		if ifc, err := net.InterfaceByIndex(int(ifIdx)); err == nil && ifc.Name != excludeTUN {
			return DefaultInterface{
				Index:    uint32(ifc.Index),
				Name:     ifc.Name,
				Gateway4: windowsDefaultGateway(windows.AF_INET, uint32(ifc.Index)),
				Gateway6: windowsDefaultGateway(windows.AF_INET6, uint32(ifc.Index)),
			}, nil
		}
	}

	// Fallback: first UP, non-loopback, non-TUN interface with a global unicast address.
	ifaces, err := net.Interfaces()
	if err != nil {
		return DefaultInterface{}, err
	}
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 || ifc.Name == excludeTUN {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			addr, ok := netip.AddrFromSlice(ipNet.IP)
			if ok && addr.Unmap().IsGlobalUnicast() {
				return DefaultInterface{
					Index:    uint32(ifc.Index),
					Name:     ifc.Name,
					Gateway4: windowsDefaultGateway(windows.AF_INET, uint32(ifc.Index)),
					Gateway6: windowsDefaultGateway(windows.AF_INET6, uint32(ifc.Index)),
				}, nil
			}
		}
	}
	return DefaultInterface{}, ErrNoDefaultInterface
}

// windowsDefaultGateway returns the next hop of the lowest-metric default
// route of family on interface ifIndex, or the zero Addr when that interface
// has no default route with a gateway (for example a point-to-point link).
func windowsDefaultGateway(family uint16, ifIndex uint32) netip.Addr {
	var table *windows.MibIpForwardTable2
	if err := windows.GetIpForwardTable2(family, &table); err != nil || table == nil {
		return netip.Addr{}
	}
	defer windows.FreeMibTable(unsafe.Pointer(table))

	var (
		best       netip.Addr
		bestMetric uint32
	)
	for _, row := range table.Rows() {
		if row.InterfaceIndex != ifIndex || row.DestinationPrefix.PrefixLength != 0 {
			continue
		}
		gw := sockaddrInetAddr(&row.NextHop)
		if !gw.IsValid() || gw.IsUnspecified() {
			continue
		}
		if !best.IsValid() || row.Metric < bestMetric {
			best, bestMetric = gw, row.Metric
		}
	}
	return best
}

// sockaddrInetAddr decodes the address in a SOCKADDR_INET union.
func sockaddrInetAddr(sa *windows.RawSockaddrInet) netip.Addr {
	raw := (*[24]byte)(unsafe.Pointer(&sa.Data))
	switch sa.Family {
	case windows.AF_INET:
		// sockaddr_in: family, port, then the 4-byte address.
		return netip.AddrFrom4([4]byte(raw[0:4]))
	case windows.AF_INET6:
		// sockaddr_in6: family, port, 4-byte flowinfo, then the 16-byte address.
		return netip.AddrFrom16([16]byte(raw[4:20])).Unmap()
	default:
		return netip.Addr{}
	}
}

var _ = procGetBestIfEx

package client

// OutboundSummary is one pool's share of the connection summary.
type OutboundSummary struct {
	Tag       string `json:"tag"`
	Transport string `json:"transport"`
	Total     int    `json:"total"`
	Active    int    `json:"active"`
	Load      uint32 `json:"load"`
	Draining  int    `json:"draining,omitempty"`
}

// OutboundSummaries reports every live pool in tag order.
func OutboundSummaries() []OutboundSummary {
	pools := snapshotPools()
	out := make([]OutboundSummary, 0, len(pools))
	for _, pool := range pools {
		s := OutboundSummary{Tag: pool.tag, Transport: "grpc"}
		if pool.quic != nil {
			st := pool.quic.Stats()
			s.Transport = "quic"
			s.Draining = st.Draining
			if st.Connected {
				s.Total = 1
				if st.ActiveStreams > 0 {
					s.Active = 1
				}
				s.Load = uint32(min(st.ActiveStreams, int64(^uint32(0)))) // #nosec G115 -- bounded by min
			}
		} else {
			s.Total, s.Active, s.Load = pool.queue.GetConnectionSummary()
			s.Draining = pool.queue.GetDrainingCount()
		}
		out = append(out, s)
	}
	return out
}

// PoolTags lists the live pool tags in order.
func PoolTags() []string {
	pools := snapshotPools()
	tags := make([]string, len(pools))
	for i, pool := range pools {
		tags[i] = pool.tag
	}
	return tags
}

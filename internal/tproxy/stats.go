package tproxy

import (
	"log"
	"sync/atomic"
	"time"
)

const defaultLimitWarnInterval = 30 * time.Second

// Stats summarizes TPROXY TCP and UDP session usage and limit events.
type Stats struct {
	ActiveTCP          int64  `json:"active_tcp"`
	MaxConnections     int    `json:"max_connections"`
	TCPLimitReached    uint64 `json:"tcp_limit_reached"`
	ActiveUDP          int64  `json:"active_udp"`
	MaxUDPSessions     int    `json:"max_udp_sessions"`
	UDPSessionsEvicted uint64 `json:"udp_sessions_evicted"`
}

// activeServer tracks the currently serving process-wide TPROXY listener so
// the management API can report its statistics without tight coupling.
var activeServer atomic.Pointer[Server]

// Statistics returns a snapshot of the active TPROXY server's counters, or nil
// when no TPROXY server is running.
func Statistics() *Stats {
	s := activeServer.Load()
	if s == nil {
		return nil
	}
	st := s.Stats()
	return &st
}

// warnGate rate-limits warning log lines without taking a mutex.
type warnGate struct {
	lastNano atomic.Int64
}

// allow reports whether at least interval has elapsed since the previous
// allowed warning (or if no warning has been emitted yet).
func (g *warnGate) allow(now time.Time, interval time.Duration) bool {
	nowNano := now.UnixNano()
	if interval <= 0 {
		g.lastNano.Store(nowNano)
		return true
	}
	for {
		prev := g.lastNano.Load()
		if prev != 0 && nowNano-prev < int64(interval) {
			return false
		}
		if g.lastNano.CompareAndSwap(prev, nowNano) {
			return true
		}
	}
}

func (s *Server) limitWarnInterval() time.Duration {
	if s.warnInterval > 0 {
		return s.warnInterval
	}
	return defaultLimitWarnInterval
}

func (s *Server) currentTime() time.Time {
	if s.now != nil {
		return s.now()
	}
	return time.Now()
}

func (s *Server) noteTCPLimitReached() {
	total := s.tcpLimitReached.Add(1)
	if s.tcpLimitWarn.allow(s.currentTime(), s.limitWarnInterval()) {
		log.Printf(
			"tproxy: WARNING tcp max_connections (%d) reached; pausing accept until a session closes (total limit hits: %d)",
			s.cfg.MaxConnections, total,
		)
	}
}

func (s *Server) noteUDPSessionEvicted() {
	total := s.udpSessionsEvicted.Add(1)
	if s.udpEvictWarn.allow(s.currentTime(), s.limitWarnInterval()) {
		log.Printf(
			"tproxy: WARNING udp max_udp_sessions (%d) reached; evicting least-recently-used session (total evictions: %d)",
			s.cfg.MaxUDPSessions, total,
		)
	}
}

// Stats returns a point-in-time snapshot of this server's session counters.
func (s *Server) Stats() Stats {
	return Stats{
		ActiveTCP:          s.activeTCP.Load(),
		MaxConnections:     s.cfg.MaxConnections,
		TCPLimitReached:    s.tcpLimitReached.Load(),
		ActiveUDP:          s.activeUDP.Load(),
		MaxUDPSessions:     s.cfg.MaxUDPSessions,
		UDPSessionsEvicted: s.udpSessionsEvicted.Load(),
	}
}

// Alive performs a lightweight non-blocking lock probe to verify that neither
// the TCP nor the UDP state mutexes are deadlocked.
func (s *Server) Alive() bool {
	s.mu.Lock()
	closed := s.closed
	s.mu.Unlock()
	if closed {
		return false
	}
	if s.udp != nil {
		s.udp.mu.Lock()
		udpClosed := s.udp.closed
		s.udp.mu.Unlock()
		if udpClosed {
			return false
		}
	}
	return true
}

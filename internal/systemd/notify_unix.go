//go:build unix

package systemd

import (
	"net"
	"time"
)

func sendDatagram(socketPath, payload string) (bool, error) {
	addrName := socketPath
	if addrName[0] == '@' {
		addrName = "\x00" + addrName[1:]
	}
	conn, err := net.DialUnix("unixgram", nil, &net.UnixAddr{
		Name: addrName,
		Net:  "unixgram",
	})
	if err != nil {
		return false, err
	}
	defer func() { _ = conn.Close() }()

	_ = conn.SetWriteDeadline(time.Now().Add(notifyWriteTimeout))
	if _, err := conn.Write([]byte(payload)); err != nil {
		return false, err
	}
	return true, nil
}

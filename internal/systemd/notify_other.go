//go:build !unix

package systemd

func sendDatagram(_, _ string) (bool, error) {
	return false, nil
}

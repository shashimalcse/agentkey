//go:build !darwin && !linux

package server

import "net"

// peerPID is not implemented on this platform yet (Windows: GetNamedPipeClientProcessId).
func peerPID(net.Conn) int { return 0 }

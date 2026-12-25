//go:build !linux

package tcpcc

import (
	"syscall"

	E "github.com/sagernet/sing/common/exceptions"
)

func set(_ syscall.RawConn, algorithm string) error {
	return E.New("tcp_congestion ", algorithm, ": only Linux and Android let an app choose")
}

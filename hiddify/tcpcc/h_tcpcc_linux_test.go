package tcpcc

import (
	"context"
	"net"
	"os"
	"strings"
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func hOf(t *testing.T, conn syscall.Conn) (name string) {
	raw, err := conn.SyscallConn()
	require.NoError(t, err)
	require.NoError(t, raw.Control(func(fd uintptr) { name, err = unix.GetsockoptString(int(fd), unix.IPPROTO_TCP, unix.TCP_CONGESTION) }))
	require.NoError(t, err)
	return name
}

func TestH_TCPCongestion(t *testing.T) {
	system, err := os.ReadFile("/proc/sys/net/ipv4/tcp_congestion_control")
	require.NoError(t, err)
	available, err := os.ReadFile("/proc/sys/net/ipv4/tcp_available_congestion_control")
	require.NoError(t, err)
	listen := func(algorithm, address string) (string, error) {
		config := net.ListenConfig{Control: Control(algorithm)}
		listener, err := config.Listen(context.Background(), "tcp", address)
		if err != nil {
			return "", err
		}
		defer listener.Close()
		return hOf(t, listener.(*net.TCPListener)), nil
	}
	expected := strings.TrimSpace(string(system))
	if strings.Contains(string(available), "bbr") {
		expected = "bbr"
	}
	got, err := listen("", "0.0.0.0:0")
	require.NoError(t, err)
	require.Equal(t, expected, got)
	for algorithm, address := range map[string]string{"": "127.0.0.1:0", System: "0.0.0.0:0"} {
		got, err = listen(algorithm, address)
		require.NoError(t, err)
		require.Equal(t, strings.TrimSpace(string(system)), got)
	}
	got, err = listen("reno", "0.0.0.0:0")
	require.NoError(t, err)
	require.Equal(t, "reno", got)
	_, err = listen("nonsense", "0.0.0.0:0")
	require.ErrorContains(t, err, "tcp_congestion nonsense")
}

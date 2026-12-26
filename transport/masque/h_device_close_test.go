//go:build with_gvisor

package masque

import (
	"context"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/sagernet/sing-box/hiddify/devicelife"
	"github.com/sagernet/sing-box/hiddify/tundevice"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/logger"

	"github.com/stretchr/testify/require"
)

// Closing the device twice is not a panic. The packets that no read took are released, and so is one that the stack
// sends after the close: each closed tunnel leaked them.
func TestH_StackDeviceCloseReleasesPackets(t *testing.T) {
	device, err := newStackDevice(DeviceOptions{
		Context: context.Background(),
		Logger:  logger.NOP(),
		MTU:     DefaultMTU,
		Address: []netip.Prefix{netip.MustParsePrefix("172.16.0.2/32")},
	})
	require.NoError(t, err)
	queued, late := buf.New(), buf.New()
	device.send([]*buf.Buffer{queued})
	require.NoError(t, device.Close())
	require.NotPanics(t, func() { require.NoError(t, device.Close()) })
	device.send([]*buf.Buffer{late})
	require.Zero(t, queued.Cap(), "the packet in the queue was not released")
	require.Zero(t, late.Cap(), "the packet after the close was not released")
	_, err = device.Read(make([]byte, 2000), make([]tundevice.ReadPacket, 1))
	require.ErrorIs(t, err, os.ErrClosed)
}

// A start after the close is refused, and a second start too: the start sent on the events channel
// the close had closed, a panic that took the core down, and a second start blocked for good.
func TestH_StackDeviceStartsOnceAndNotAfterClose(t *testing.T) {
	newDevice := func() *stackDevice {
		device, err := newStackDevice(DeviceOptions{
			Context: context.Background(),
			Logger:  logger.NOP(),
			MTU:     DefaultMTU,
			Address: []netip.Prefix{netip.MustParsePrefix("172.16.0.2/32")},
		})
		require.NoError(t, err)
		return device
	}
	closed := newDevice()
	require.NoError(t, closed.Close())
	require.NotPanics(t, func() { require.ErrorIs(t, closed.Start(), os.ErrClosed) })

	twice := newDevice()
	defer twice.Close()
	require.NoError(t, twice.Start())
	result := make(chan error, 1)
	go func() { result <- twice.Start() }()
	select {
	case err := <-result:
		require.ErrorIs(t, err, devicelife.ErrStarted)
	case <-time.After(5 * time.Second):
		t.Fatal("a second start blocks")
	}
}

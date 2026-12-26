package masque

import (
	"context"
	"net"
	"net/netip"
	"os"
	"sync"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/hiddify/devicelife"
	_ "github.com/sagernet/sing-box/hiddify/h2window/tunroom" // shares the memory
	"github.com/sagernet/sing-box/hiddify/tcpcc"
	wgTun "github.com/sagernet/sing-box/hiddify/tundevice"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// stackDevice is the network stack in the tunnel: that of the other tunnels (sing-tun's Go), whose packets the
// tunnel reads. It was gVisor's, which knows no BBR: where 2 % of the packets are lost, an upload over WARP got a
// few Mbit/s. Nor did its windows share the memory with the other protocols.
type stackDevice struct {
	stack        *tun.Go
	memoryTun    *tun.MemoryTun
	mtu          uint32
	inet4Address netip.Addr
	inet6Address netip.Addr
	outgoing     chan *buf.Buffer
	events       chan wgTun.Event
	closed       chan struct{}
	closeOnce    sync.Once
	life         devicelife.Life
}

// outgoingPackets is how many packets wait for the tunnel, besides those in the stack's own queue.
const outgoingPackets = 256

// stackMTU keeps the stack's packets 28 bytes below an MTU over 1280, as gVisor's were, by the TCP options it left
// room for. WARP takes packets of 1390 bytes and drops those of 1400 without a word: with an MTU of 1400 a
// connection hung with its first full packet.
func stackMTU(mtu uint32) uint32 {
	return min(mtu, max(mtu-28, DefaultMTU))
}

func newStackDevice(options DeviceOptions) (*stackDevice, error) {
	d := &stackDevice{
		mtu:      options.MTU,
		outgoing: make(chan *buf.Buffer, outgoingPackets),
		events:   make(chan wgTun.Event, 1),
		closed:   make(chan struct{}),
	}
	for _, prefix := range options.Address {
		if address := prefix.Addr(); address.Is4() && !d.inet4Address.IsValid() {
			d.inet4Address = address
		} else if address.Is6() && !d.inet6Address.IsValid() {
			d.inet6Address = address
		}
	}
	stackMTU := stackMTU(options.MTU)
	d.memoryTun = tun.NewMemoryTun(tun.MemoryTunOptions{MTU: int(stackMTU), Outbound: d.send})
	stackOptions := tun.StackOptions{
		Context:              options.Context,
		Tun:                  d.memoryTun,
		TunOptions:           tun.Options{MTU: stackMTU},
		Handler:              options.Handler,
		Logger:               options.Logger,
		UDPTimeout:           options.UDPTimeout,
		ICMPTimeout:          C.ICMPTimeout,
		TCPCongestionControl: tcpcc.Default,
		HTCPCongestion:       options.TCPCongestion,
	}
	stack, err := tun.NewGo(stackOptions)
	if err != nil {
		d.memoryTun.Close()
		return nil, err
	}
	d.stack = stack
	// The connection checks and the tests use a device that nobody starts.
	if err = stack.Start(); err != nil {
		return nil, E.Errors(err, stack.Close(), d.memoryTun.Close())
	}
	return d, nil
}

func (d *stackDevice) Start() error {
	if err := d.life.BeginStart(); err != nil { // once, and never after Close, see devicelife
		return err
	}
	defer d.life.EndStart()
	d.events <- wgTun.EventUp
	return nil
}

func (d *stackDevice) Close() error {
	d.life.BeginClose() // waits for a start under way, and no start runs after it
	defer d.life.EndClose()
	var err error
	d.closeOnce.Do(func() {
		close(d.closed)
		close(d.events)
		err = E.Errors(d.stack.Close(), d.memoryTun.Close())
		for {
			select {
			case packet := <-d.outgoing:
				packet.Release()
			default:
				return
			}
		}
	})
	return err
}

func (d *stackDevice) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	destination = destination.Unwrap() // an IPv4-mapped address is IPv4, not IPv6
	bind, err := d.bindAddress(destination)
	if err != nil {
		return nil, err
	}
	switch N.NetworkName(network) {
	case N.NetworkTCP:
		// the stack retries SYN for about a minute; give up after the TCP timeout, as a direct dial does
		ctx, cancel := context.WithTimeout(ctx, C.TCPTimeout)
		defer cancel()
		conn, err := d.stack.DialTCP(ctx, bind, destination.AddrPort())
		if err != nil {
			return nil, err
		}
		return conn, nil
	case N.NetworkUDP:
		conn, err := d.stack.DialUDP(netip.AddrPortFrom(bind, 0), destination.AddrPort())
		if err != nil {
			return nil, err
		}
		return conn, nil
	default:
		return nil, E.Extend(N.ErrUnknownNetwork, network)
	}
}

func (d *stackDevice) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	bind, err := d.bindAddress(destination.Unwrap())
	if err != nil {
		return nil, err
	}
	conn, err := d.stack.ListenUDP(netip.AddrPortFrom(bind, 0))
	if err != nil {
		return nil, err
	}
	return conn, nil
}

func (d *stackDevice) bindAddress(destination M.Socksaddr) (netip.Addr, error) {
	if destination.IsIPv4() {
		if !d.inet4Address.IsValid() {
			return netip.Addr{}, E.New("missing IPv4 local address")
		}
		return d.inet4Address, nil
	}
	if !d.inet6Address.IsValid() {
		return netip.Addr{}, E.New("missing IPv6 local address")
	}
	return d.inet6Address, nil
}

// send hands the stack's packets to the tunnel. It waits while the tunnel is busy, so that the stack holds its
// connections back.
func (d *stackDevice) send(packets []*buf.Buffer) {
	for i, packet := range packets {
		select {
		case <-d.closed: // checked first: with room in the queue, a select picks either
			buf.ReleaseMulti(packets[i:])
			return
		default:
		}
		select {
		case d.outgoing <- packet:
		case <-d.closed:
			buf.ReleaseMulti(packets[i:])
			return
		}
	}
}

func (d *stackDevice) Read(slab []byte, packets []wgTun.ReadPacket) (int, error) {
	select {
	case packet := <-d.outgoing:
		defer packet.Release()
		size := copy(slab[wgTun.ReadPacketSpacing:len(slab)-wgTun.ReadPacketSpacing], packet.Bytes())
		packets[0] = wgTun.ReadPacket{Offset: wgTun.ReadPacketSpacing, Size: size}
		return 1, nil
	case <-d.closed:
		return 0, os.ErrClosed
	}
}

func (d *stackDevice) Write(bufs [][]byte, offset int) (int, error) {
	packets := make([][]byte, 0, len(bufs))
	for _, packet := range bufs {
		if len(packet) > offset {
			packets = append(packets, packet[offset:])
		}
	}
	if len(packets) == 0 {
		return 0, nil
	}
	if _, err := d.memoryTun.WritePackets(packets); err != nil {
		return 0, err
	}
	return len(packets), nil
}

func (d *stackDevice) MTU() (int, error) { return int(d.mtu), nil }

func (d *stackDevice) Name() (string, error) { return "sing-box", nil }

func (d *stackDevice) Events() <-chan wgTun.Event { return d.events }

func (d *stackDevice) BatchSize() int { return 1 }

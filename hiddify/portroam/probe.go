package portroam

import (
	"context"
	"encoding/binary"
	"math/rand/v2"
	"net"
	"sync"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// question asks for the address of a name, with padding (RFC 7830) that makes the packet ProbeSize bytes long.
func question(id uint16) []byte {
	const name = "\x03www\x0acloudflare\x03com\x00"
	const size = ProbeSize - 28 // IPv4 and UDP
	b := binary.BigEndian.AppendUint16(make([]byte, 0, size), id)
	b = append(b, 1, 0, 0, 1, 0, 0, 0, 0, 0, 1)
	b = append(b, name...)
	b = append(b, 0, 1, 0, 1)
	b = append(b, 0, 0, 41, 4, 208, 0, 0, 0, 0) // OPT
	padding := size - len(b) - 6
	b = binary.BigEndian.AppendUint16(b, uint16(padding+4))
	b = append(b, 0, 12)
	b = binary.BigEndian.AppendUint16(b, uint16(padding))
	return append(b, make([]byte, padding)...)
}

// DNSProbe is a probe through the tunnel: a question to a public DNS server. Each connection asks for a while only.
func DNSProbe(ctx context.Context, tunnel N.Dialer, server M.Socksaddr) func() error {
	var (
		access sync.Mutex
		conn   net.Conn
	)
	context.AfterFunc(ctx, func() {
		access.Lock()
		defer access.Unlock()
		if conn != nil {
			conn.Close()
		}
	})
	return func() error {
		access.Lock()
		defer access.Unlock()
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if conn == nil {
			dialed, err := tunnel.DialContext(ctx, N.NetworkUDP, server)
			if err != nil {
				return err
			}
			conn = dialed
			go func() { // the answers matter where they come in, not here
				buffer := make([]byte, 1500)
				for {
					if _, err := dialed.Read(buffer); err != nil {
						access.Lock()
						if conn == dialed {
							conn = nil
						}
						access.Unlock()
						dialed.Close()
						return
					}
				}
			}()
		}
		_, err := conn.Write(question(uint16(rand.Uint32())))
		return err
	}
}

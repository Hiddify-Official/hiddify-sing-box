//go:build with_utls

package tls

import (
	"context"
	"crypto/mldsa"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"io"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/stretchr/testify/require"
)

// A client with mldsa65_verify takes only a server that signs with that key. One without it takes both.
func TestH_RealityMldsa65(t *testing.T) {
	encode := base64.RawURLEncoding.EncodeToString
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	other, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	seed, verify := encode(key.Bytes()), encode(key.PublicKey().Bytes())
	// the certificate with the signature has to fit into the one of the camouflage site
	large := pkix.Extension{Id: asn1.ObjectIdentifier{1, 2, 3}, Value: make([]byte, 4000)}
	for _, c := range []struct {
		name, seed, verify string
		works              bool
	}{
		{"both", seed, verify, true},
		{"server only", seed, "", true},
		{"client only", "", verify, false},
		{"other key", encode(other.Bytes()), verify, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			server, err := NewRealityServer(ctx, logger.NOP(), option.InboundTLSOptions{Enabled: true, ServerName: "www.example.com", Reality: &option.InboundRealityOptions{
				Enabled: true, PrivateKey: "UuMBgl7MXTPx9inmQp2UC7Jcnwc6XYbwDNebonM-FCc", Mldsa65Seed: c.seed,
				Handshake: option.InboundRealityHandshakeOptions{ServerOptions: func() option.ServerOptions {
					dest := M.ParseSocksaddr(hStartTLSDest(t, large))
					return option.ServerOptions{Server: dest.AddrString(), ServerPort: dest.Port}
				}()},
			}})
			require.NoError(t, err)
			client, err := NewRealityClient(ctx, logger.NOP(), "127.0.0.1", option.OutboundTLSOptions{
				Enabled: true, ServerName: "www.example.com", UTLS: &option.OutboundUTLSOptions{Enabled: true, Fingerprint: "chrome"},
				Reality: &option.OutboundRealityOptions{Enabled: true, PublicKey: "jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0", Mldsa65Verify: c.verify},
			})
			require.NoError(t, err)
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)
			defer listener.Close()
			go func() {
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				defer conn.Close()
				if tlsConn, err := ServerHandshake(ctx, conn, server); err == nil {
					io.Copy(tlsConn, tlsConn)
				}
			}()
			conn, err := net.Dial("tcp", listener.Addr().String())
			require.NoError(t, err)
			defer conn.Close()
			tlsConn, err := ClientHandshake(ctx, conn, client)
			if !c.works {
				require.ErrorIs(t, err, errRealityMldsa65)
				require.True(t, hRealityAnswered(err))
				return
			}
			require.NoError(t, err)
			_, err = tlsConn.Write([]byte("ping"))
			require.NoError(t, err)
			got := make([]byte, 4)
			_, err = io.ReadFull(tlsConn, got)
			require.NoError(t, err)
			require.Equal(t, "ping", string(got))
		})
	}
	_, err = hRealityMldsa65Verify(&option.OutboundRealityOptions{Mldsa65Verify: seed})
	require.ErrorContains(t, err, "mldsa65_verify")
}

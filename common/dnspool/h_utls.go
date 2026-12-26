package dnspool

import (
	"context"
	"crypto/tls"
	"net"
	"time"

	multidns "github.com/hiddify/hmrd_multi_resolver_dns"
	utls "github.com/refraction-networking/utls"
	"golang.org/x/net/http2"
)

// useUTLS has the DoT and DoH connections to a resolver start with the ClientHello of id.
func useUTLS(config *multidns.ResolverConfig, id *utls.ClientHelloID) {
	if id == nil {
		return
	}
	handshake := func(ctx context.Context, conn net.Conn, tlsConfig *tls.Config) (net.Conn, error) {
		client := utls.UClient(conn, &utls.Config{ServerName: tlsConfig.ServerName, NextProtos: tlsConfig.NextProtos, RootCAs: tlsConfig.RootCAs}, *id)
		if err := client.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return nil, err
		}
		return client, nil
	}
	config.TLSClient = handshake
	if config.Protocol != multidns.ProtoDoH {
		return
	}
	dial := config.Dialer
	config.RoundTripper = &http2.Transport{ // net/http speaks HTTP/2 over its own TLS alone
		IdleConnTimeout: 30 * time.Second,
		ReadIdleTimeout: 10 * time.Second,
		DialTLSContext: func(ctx context.Context, network, address string, tlsConfig *tls.Config) (net.Conn, error) {
			ctx, cancel := context.WithTimeout(ctx, ProbeTimeout)
			defer cancel()
			conn, err := dial(ctx, network, address)
			if err != nil {
				return nil, err
			}
			return handshake(ctx, conn, tlsConfig)
		},
	}
}

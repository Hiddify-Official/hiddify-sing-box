//go:build with_grpc

package v2ray

import (
	"bytes"
	"context"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/logger"

	"github.com/stretchr/testify/require"
	"github.com/xtls/xray-core/transport/internet/grpc/encoding"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

// A client in Xray's multi mode, whose messages hold any number of pieces, against both servers.
func TestH_GRPCMultiMode(t *testing.T) {
	for _, lite := range []bool{false, true} {
		for serviceName, method := range map[string]string{
			"Tun Service":        "/Tun%20Service/TunMulti",
			"/my/path/one|a two": "/my/path/a%20two",
		} {
			name := "grpc"
			if lite {
				name = "grpc-lite"
			}
			t.Run(name+serviceName, func(t *testing.T) {
				server, err := NewGRPCServer(context.Background(), logger.NOP(), option.V2RayGRPCOptions{ServiceName: serviceName, ForceLite: lite}, nil, &hEchoHandler{})
				require.NoError(t, err)
				listener, err := net.Listen("tcp", "127.0.0.1:0")
				require.NoError(t, err)
				go server.Serve(listener)
				defer server.Close()
				client, err := grpc.NewClient(listener.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
				require.NoError(t, err)
				defer client.Close()
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				stream, err := client.NewStream(ctx, &grpc.StreamDesc{ServerStreams: true, ClientStreams: true}, method)
				require.NoError(t, err)
				big := bytes.Repeat([]byte("hiddify!"), 1024)
				var sent, received []byte
				for _, message := range [][][]byte{{[]byte("one")}, {[]byte("two"), {}, []byte("three")}, {}, {big, big, []byte("end"), big}} {
					require.NoError(t, stream.SendMsg(&encoding.MultiHunk{Data: message}))
					sent = append(sent, bytes.Join(message, nil)...)
				}
				for len(received) < len(sent) {
					var message encoding.MultiHunk
					require.NoError(t, stream.RecvMsg(&message))
					received = append(received, bytes.Join(message.Data, nil)...)
				}
				require.Equal(t, sent, received)
			})
		}
	}
}

package v2raygrpc

import (
	"errors"

	"google.golang.org/grpc"
)

// hRegisterServer registers the stream every client knows and, unless multiStreamName is empty, the
// one of Xray's multi mode ("multiMode": true), which a client of ours never asks for: without it an
// Xray client in that mode was refused with "unknown method TunMulti".
func hRegisterServer(server *grpc.Server, handler GunServiceServer, name string, streamName string, multiStreamName string) {
	desc := ServerDesc(name, streamName)
	if multiStreamName != "" {
		desc.Streams = append(desc.Streams, grpc.StreamDesc{
			StreamName: multiStreamName,
			Handler: func(server any, stream grpc.ServerStream) error {
				return server.(GunServiceServer).Tun(&hMultiStream{ServerStream: stream})
			},
			ServerStreams: true,
			ClientStreams: true,
		})
	}
	server.RegisterService(&desc, handler)
}

// hMultiStream is a stream of the multi mode: a message has any number of pieces. One with a single
// piece is the same on the wire as a Hunk, which is what it sends.
type hMultiStream struct {
	grpc.ServerStream
}

func (s *hMultiStream) Send(hunk *Hunk) error {
	return s.SendMsg(hunk)
}

// Recv is not used: GRPCConn reads the messages itself, those of several pieces too (see h_codec.go).
func (s *hMultiStream) Recv() (*Hunk, error) {
	return nil, errors.ErrUnsupported
}

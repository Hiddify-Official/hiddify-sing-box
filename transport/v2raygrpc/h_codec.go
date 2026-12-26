package v2raygrpc

import (
	"encoding/binary"
	"io"

	E "github.com/sagernet/sing/common/exceptions"

	"google.golang.org/grpc/encoding"
	"google.golang.org/grpc/mem"
	"google.golang.org/protobuf/encoding/protowire"

	_ "google.golang.org/grpc/encoding/proto" // registers the codec that hCodec stands in front of
)

// A message was unmarshaled by the protobuf library, which copies its data into a buffer made for it. Nothing reuses
// those: at 9 Gbit/s they were 1.2 GB a second, and what the garbage collector had not come to yet was most of the
// memory of a download. grpc-go has the data in buffers that are reused, so it is read out of them.
//
// The codec replaces grpc-go's in the process, as naming another one for a call shows in the content-type of each
// request. All messages but hMessage go to the one it replaces.
type hCodec struct{ encoding.CodecV2 }

func init() {
	encoding.RegisterCodecV2(hCodec{encoding.GetCodecV2("proto")})
}

func (c hCodec) Unmarshal(data mem.BufferSlice, v any) error {
	if message, ok := v.(*hMessage); ok {
		return message.take(data)
	}
	return c.CodecV2.Unmarshal(data, v)
}

// hMessage is a Hunk, or a MultiHunk of Xray, that was received: any number of data fields with the number 1.
type hMessage struct {
	size    int             // on the wire, without gRPC's own header
	buffers mem.BufferSlice // held until all is read
	at      int             // in the first of them
	left    int             // of all
	data    int             // that is left of the current field
}

func (m *hMessage) take(buffers mem.BufferSlice) error {
	buffers.Ref()
	*m = hMessage{size: buffers.Len(), left: buffers.Len(), buffers: append(m.buffers[:0], buffers...)}
	return nil
}

// Read reads the data of the message, and answers io.EOF at its end.
func (m *hMessage) Read(p []byte) (n int, err error) {
	for n < len(p) {
		if m.data == 0 {
			if err = m.nextField(); err != nil {
				break
			}
			continue
		}
		copied := m.raw(p[n:min(len(p), n+m.data)])
		m.data -= copied
		n += copied
	}
	if n > 0 {
		return n, nil
	}
	return 0, err
}

// raw reads from the buffers, and gives back those that are done.
func (m *hMessage) raw(p []byte) (n int) {
	for n < len(p) && len(m.buffers) > 0 {
		piece := m.buffers[0].ReadOnlyData()[m.at:]
		copied := copy(p[n:], piece)
		n += copied
		m.at += copied
		if copied == len(piece) {
			m.buffers[0].Free()
			m.buffers[0] = nil
			m.buffers, m.at = m.buffers[1:], 0
		}
	}
	m.left -= n
	return n
}

// ReadByte is for the numbers between the data.
func (m *hMessage) ReadByte() (byte, error) {
	var b [1]byte
	if m.raw(b[:]) == 0 {
		return 0, io.EOF
	}
	return b[0], nil
}

// nextField goes to the next field with data, over those that are not known.
func (m *hMessage) nextField() error {
	for m.left > 0 {
		tag, err := binary.ReadUvarint(m)
		if err != nil {
			return errMessage
		}
		number, wireType := protowire.DecodeTag(tag)
		var length uint64
		switch wireType {
		case protowire.BytesType:
			length, err = binary.ReadUvarint(m)
		case protowire.VarintType:
			_, err = binary.ReadUvarint(m)
		case protowire.Fixed32Type:
			length = 4
		case protowire.Fixed64Type:
			length = 8
		default:
			return errMessage
		}
		if err != nil || length > uint64(m.left) {
			return errMessage
		}
		if number == 1 && wireType == protowire.BytesType {
			if length > 0 {
				m.data = int(length)
				return nil
			}
			continue
		}
		for skip := int(length); skip > 0; {
			var discard [64]byte
			skip -= m.raw(discard[:min(skip, len(discard))])
		}
	}
	return io.EOF
}

var errMessage = E.New("gRPC: malformed message")

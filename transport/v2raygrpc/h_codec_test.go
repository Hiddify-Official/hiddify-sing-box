package v2raygrpc

import (
	"bytes"
	"errors"
	"io"
	"math/rand/v2"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/encoding"
	"google.golang.org/grpc/mem"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

// cut hands content over in buffers of random sizes, as the frames of HTTP/2 come, and counts those that were freed.
func cut(content []byte, freed *int) (slice mem.BufferSlice) {
	for len(content) > 0 {
		n := min(len(content), 1+rand.IntN(3000))
		piece := append(make([]byte, 0, 4096), content[:n]...) // grpc-go does not count smaller ones
		slice = append(slice, mem.NewBuffer(&piece, countingPool{freed}))
		content = content[n:]
	}
	return slice
}

type countingPool struct{ freed *int }

func (countingPool) Get(length int) *[]byte { b := make([]byte, length); return &b }
func (p countingPool) Put(*[]byte)          { *p.freed++ }

func TestH_MessageIsReadFromItsBuffers(t *testing.T) {
	codec := encoding.GetCodecV2("proto")
	first, second := bytes.Repeat([]byte("0123456789"), 3300), []byte("second")
	hunk, err := proto.Marshal(&Hunk{Data: first})
	require.NoError(t, err)
	multi := protowire.AppendBytes(protowire.AppendTag(append([]byte(nil), hunk...), 1, protowire.BytesType), nil)
	multi = protowire.AppendVarint(protowire.AppendTag(multi, 7, protowire.VarintType), 300) // not known
	multi = protowire.AppendBytes(protowire.AppendTag(multi, 9, protowire.BytesType), make([]byte, 200))
	multi = protowire.AppendBytes(protowire.AppendTag(multi, 1, protowire.BytesType), second)
	for name, test := range map[string]struct{ wire, data []byte }{
		"hunk": {hunk, first}, "pieces": {multi, append(append([]byte(nil), first...), second...)}, "empty": {nil, nil},
	} {
		for range 20 {
			freed := 0
			buffers := cut(test.wire, &freed)
			count := len(buffers)
			var message hMessage
			require.NoError(t, codec.Unmarshal(buffers, &message), name)
			buffers.Free() // as grpc-go does
			require.Zero(t, freed, name)
			require.Equal(t, len(test.wire), message.size, name)
			data, err := io.ReadAll(&message)
			require.NoError(t, err, name)
			require.True(t, bytes.Equal(test.data, data), name)
			require.Equal(t, count, freed, "%s: buffers are kept", name)
		}
	}
	// other messages are as before
	var decoded Hunk
	require.NoError(t, codec.Unmarshal(mem.BufferSlice{mem.SliceBuffer(hunk)}, &decoded))
	require.Equal(t, first, decoded.Data)
	require.Equal(t, "proto", codec.Name())
}

func TestH_MalformedMessage(t *testing.T) {
	for _, wire := range [][]byte{{0x0a}, {0x0a, 0x05, 'a'}, {0x0f}, {0x80}, {0x0a, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01}} {
		var message hMessage
		require.NoError(t, message.take(mem.BufferSlice{mem.SliceBuffer(wire)}))
		_, err := io.ReadAll(&message)
		require.True(t, errors.Is(err, errMessage), "%x: %v", wire, err)
	}
}

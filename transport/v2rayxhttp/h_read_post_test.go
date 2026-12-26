package xhttp

import (
	"bytes"
	"io"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestH_ReadPost(t *testing.T) {
	data := bytes.Repeat([]byte("hiddify!"), 125000) // 1 MB
	for _, c := range []struct {
		sent         int
		length       int64
		want         int
		isIncomplete bool
	}{
		{0, 0, 0, false}, {10, 10, 10, false}, {64 << 10, 64 << 10, 64 << 10, false}, {1000000, 1000000, 1000000, false},
		{70000, -1, 70000, false}, {1000000, -1, 900000, false}, {1000000, 1000000000, 900000, false}, // the caller refuses these
		{10, 1000, 10, true}, {70000, 80000, 70000, true}, {0, 5, 0, true},
	} {
		most := 1000001
		if c.want == 900000 {
			most = 900000
		}
		post, err := hReadPost(bytes.NewReader(data[:c.sent]), c.length, most)
		if c.isIncomplete {
			require.Error(t, err)
			continue
		}
		require.NoError(t, err)
		require.True(t, bytes.Equal(data[:c.want], post), c)
	}
	allocated := testing.Benchmark(func(b *testing.B) {
		for b.Loop() {
			hReadPost(io.LimitReader(bytes.NewReader(data), 1000000), 1000000, 1000001)
		}
	}).AllocedBytesPerOp()
	require.Less(t, allocated, int64(1200000))
}

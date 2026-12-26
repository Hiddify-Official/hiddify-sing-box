package grpcname

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// Expected values follow Xray's transport/internet/grpc/config.go (same in 26.3.27 and 26.10.21).
func TestH_Names(t *testing.T) {
	for _, test := range []struct {
		name    string
		service string
		stream  string
		path    string
	}{
		{"", "", "Tun", "//Tun"},
		{"TunService", "TunService", "Tun", "/TunService/Tun"},
		{"a b", "a%20b", "Tun", "/a%20b/Tun"},
		{"/my/path/Tun", "my/path", "Tun", "/my/path/Tun"},
		{"/my/path/Tun|TunMulti", "my/path", "Tun", "/my/path/Tun"},
		{"/my/sample/path1|path2", "my/sample", "path1", "/my/sample/path1"},
		{"/a b/c d", "a%20b", "c%20d", "/a%20b/c%20d"},
		{"/abc", "", "abc", "//abc"},
		{"/", "", "", "//"},
	} {
		service, stream := Names(test.name)
		require.Equal(t, test.service, service, test.name)
		require.Equal(t, test.stream, stream, test.name)
		require.Equal(t, test.path, Path(test.name), test.name)
	}
}

// Expected values follow getTunMultiStreamName of the same file for a server.
func TestH_MultiStream(t *testing.T) {
	for _, test := range [][3]string{
		{"", "TunMulti", "//TunMulti"},
		{"TunService", "TunMulti", "/TunService/TunMulti"},
		{"a b", "TunMulti", "/a b/TunMulti"},
		{"/my/path/Tun|TunMulti", "TunMulti", "/my/path/TunMulti"},
		{"/my/sample/path1|path 2", "path%202", "/my/sample/path 2"},
		{"/my/path/Tun", "", ""},
		{"/my/path/Tun|Tun", "", ""},
	} {
		require.Equal(t, test[1], MultiStream(test[0]), test[0])
		require.Equal(t, test[2], UnescapedMultiPath(test[0]), test[0])
	}
}

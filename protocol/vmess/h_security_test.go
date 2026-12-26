package vmess

import (
	"testing"

	"github.com/sagernet/sing-box/log"

	"github.com/stretchr/testify/require"
)

func TestH_SecurityOfOldLinks(t *testing.T) {
	logger := log.NewNOPFactory().NewLogger("")
	for configured, used := range map[string]string{"none": "auto", "zero": "auto", "auto": "auto", "aes-128-gcm": "aes-128-gcm"} {
		require.Equal(t, used, hSecurity(logger, configured))
	}
}

package xhttp

import (
	"math/rand/v2"

	"github.com/sagernet/sing-box/common/xray/uuid"
	"github.com/sagernet/sing-box/option"
)

// hSessionID makes an ID for a new session, from session_id_table or a UUID.
func hSessionID(options *option.V2RayXHTTPOptions) string {
	letters := options.SessionIDLetters()
	if letters == "" || options.SessionIDLength == nil {
		id := uuid.New()
		return id.String()
	}
	id := make([]byte, options.SessionIDLength.Rand())
	for i := range id {
		id[i] = letters[rand.IntN(len(letters))]
	}
	return string(id)
}

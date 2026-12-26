package option

import (
	"math"

	Xbadoption "github.com/sagernet/sing-box/common/xray/json/badoption"
	E "github.com/sagernet/sing/common/exceptions"
)

// V2RayXHTTPSessionID are the options of the XHTTP session ID that Xray added in 2026.
type V2RayXHTTPSessionID struct {
	// Xray's new names of session_placement and session_key, which a share link has: they were
	// ignored, and the server found no session where it looked.
	SessionIDPlacement string `json:"session_id_placement,omitempty"`
	SessionIDKey       string `json:"session_id_key,omitempty"`
	// Client: the letters of the session ID, or the name of a set in xhttpSessionIDTables, and how
	// many of them. Without both the ID is a UUID.
	SessionIDTable  string            `json:"session_id_table,omitempty"`
	SessionIDLength *Xbadoption.Range `json:"session_id_length,omitempty"`
}

var xhttpSessionIDTables = map[string]string{
	"ALPHABET": "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
	"Alphabet": "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
	"BASE36":   "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ",
	"Base62":   "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
	"HEX":      "0123456789ABCDEF",
	"alphabet": "abcdefghijklmnopqrstuvwxyz",
	"base36":   "0123456789abcdefghijklmnopqrstuvwxyz",
	"hex":      "0123456789abcdef",
	"number":   "0123456789",
}

func (c *V2RayXHTTPBaseOptions) checkSessionID() error {
	if c.SessionPlacement == "" {
		c.SessionPlacement = c.SessionIDPlacement
	}
	if c.SessionKey == "" {
		c.SessionKey = c.SessionIDKey
	}
	c.SessionIDPlacement, c.SessionIDKey = "", ""
	if c.SessionIDTable == "" {
		return nil
	}
	table := c.SessionIDLetters()
	for i := range len(table) {
		if table[i] >= 0x80 {
			return E.New("session_id_table must contain only ASCII characters")
		}
	}
	// two sessions with the same ID break each other: as Xray, at least 2^31 of them
	if c.SessionIDLength == nil || c.SessionIDLength.From <= 0 || float64(c.SessionIDLength.To)*math.Log2(float64(len(table))) < 31 {
		return E.New("session_id_table or session_id_length is too small")
	}
	return nil
}

// SessionIDLetters is what a session ID is made of, "" for a UUID.
func (c *V2RayXHTTPSessionID) SessionIDLetters() string {
	if table, isName := xhttpSessionIDTables[c.SessionIDTable]; isName {
		return table
	}
	return c.SessionIDTable
}

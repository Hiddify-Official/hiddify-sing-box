package xhttp

import (
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"

	Xbadoption "github.com/sagernet/sing-box/common/xray/json/badoption"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
)

// hServerPath is what the path of every request starts with. The slash at its end only separates
// what follows in the path: Xray's clients leave it out when neither the session nor the sequence
// number does, and every request of theirs was answered 404.
func hServerPath(options *option.V2RayXHTTPOptions) string {
	path := options.GetNormalizedPath()
	if options.GetNormalizedSessionPlacement() != option.PlacementPath && options.GetNormalizedSeqPlacement() != option.PlacementPath &&
		!strings.HasSuffix(strings.SplitN(options.Path, "?", 2)[0], "/") {
		path = strings.TrimSuffix(path, "/")
	}
	return path
}

// hPostBytes is the size of the client's posts. Data in headers or cookies has to fit into the 8 KB
// of headers that servers take, Xray's and ours: with the default of 1 MB no upload arrived.
func hPostBytes(options *option.V2RayXHTTPOptions) Xbadoption.Range {
	placement := options.GetNormalizedUplinkDataPlacement()
	if options.ScMaxEachPostBytes.To == 0 && (placement == option.PlacementHeader || placement == option.PlacementCookie) {
		return Xbadoption.Range{From: 4000, To: 4000}
	}
	return options.GetNormalizedScMaxEachPostBytes()
}

// hIsPreflight tells whether a browser asks what it may send.
func hIsPreflight(request *http.Request) bool {
	return request.Method == http.MethodOptions && request.Header.Get("Access-Control-Request-Method") != ""
}

// hUploadPayload is the data of a packet-up upload, from where uplink_data_placement says. With
// auto it is wherever the client put it, so that one server serves every client, as Xray's does.
// It reads one byte more than limit at most: the caller refuses what is longer.
func hUploadPayload(options *option.V2RayXHTTPOptions, request *http.Request, limit int) ([]byte, error) {
	placement, key := options.GetNormalizedUplinkDataPlacement(), options.UplinkDataKey
	takes := func(place string) bool { return placement == place || placement == option.PlacementAuto }
	var payload []byte
	if takes(option.PlacementHeader) {
		data, err := hDecodeChunks(func(i int) string { return request.Header.Get(fmt.Sprintf("%s-%d", key, i)) })
		if err != nil {
			return nil, E.Cause(err, "decode headers ", key)
		}
		// only older clients tell the length
		if length := request.Header.Get(key + "-Length"); length != "" && length != strconv.Itoa(base64.RawURLEncoding.EncodedLen(len(data))) {
			return nil, E.New("headers ", key, " miss a part")
		}
		payload = data
	}
	if takes(option.PlacementCookie) {
		data, err := hDecodeChunks(func(i int) string {
			if cookie, _ := request.Cookie(fmt.Sprintf("%s_%d", key, i)); cookie != nil {
				return cookie.Value
			}
			return ""
		})
		if err != nil {
			return nil, E.Cause(err, "decode cookies ", key)
		}
		payload = slices.Concat(payload, data)
	}
	if takes(option.PlacementBody) {
		data, err := io.ReadAll(io.LimitReader(request.Body, int64(limit)+1))
		if err != nil {
			return nil, err
		}
		if len(payload) == 0 {
			return data, nil
		}
		payload = append(payload, data...)
	} else if len(payload) == 0 {
		return nil, E.New("no data in ", placement, " ", key)
	}
	return payload, nil
}

func hDecodeChunks(chunk func(i int) string) ([]byte, error) {
	var encoded strings.Builder
	for i := 0; ; i++ {
		part := chunk(i)
		if part == "" {
			break
		}
		encoded.WriteString(part)
	}
	return base64.RawURLEncoding.DecodeString(encoded.String())
}

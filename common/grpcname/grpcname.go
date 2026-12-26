// Package grpcname reads a gRPC transport's service_name the way Xray does.
package grpcname

import (
	"net/url"
	"strings"
)

// Names returns the service and stream names that make up the method path of service_name.
//
// A name starting with "/" is a custom path, "/<service>/<stream>": "/my/path/Tun" is service
// "my/path" and stream "Tun". Xray's server form "/<service>/<stream>|<multi stream>" also names
// the stream of its multi mode, see MultiStream.
// Any other name is the service, and the stream is "Tun". Every path segment is escaped with
// url.PathEscape, as in Xray.
func Names(serviceName string) (service string, stream string) {
	if !strings.HasPrefix(serviceName, "/") {
		return url.PathEscape(serviceName), "Tun"
	}
	lastIndex := strings.LastIndex(serviceName, "/")
	serviceIndex := max(lastIndex, 1)
	serviceParts := strings.Split(serviceName[1:serviceIndex], "/")
	for i := range serviceParts {
		serviceParts[i] = url.PathEscape(serviceParts[i])
	}
	streamNames := strings.Split(serviceName[lastIndex+1:], "|")
	return strings.Join(serviceParts, "/"), url.PathEscape(streamNames[0])
}

// MultiStream returns the name of the stream on which a server takes the multi mode of Xray's
// clients: "TunMulti" with a plain name, what follows "|" in a custom path, and none ("") in a
// custom path without it, which leaves no name to tell the two modes apart.
func MultiStream(serviceName string) string {
	if !strings.HasPrefix(serviceName, "/") {
		return "TunMulti"
	}
	stream, multiStream, _ := strings.Cut(serviceName[strings.LastIndex(serviceName, "/")+1:], "|")
	multiStream, _, _ = strings.Cut(multiStream, "|")
	if multiStream == stream {
		return ""
	}
	return url.PathEscape(multiStream)
}

// Path returns the method path of service_name as sent on the wire, "/<service>/<stream>".
func Path(serviceName string) string {
	service, stream := Names(serviceName)
	return "/" + service + "/" + stream
}

// UnescapedPath returns Path decoded, as net/http keeps it in URL.Path.
func UnescapedPath(serviceName string) string {
	return unescape(Path(serviceName))
}

// UnescapedMultiPath is the same for MultiStream, "" when there is none.
func UnescapedMultiPath(serviceName string) string {
	multiStream := MultiStream(serviceName)
	if multiStream == "" {
		return ""
	}
	service, _ := Names(serviceName)
	return unescape("/" + service + "/" + multiStream)
}

func unescape(path string) string {
	unescaped, err := url.PathUnescape(path)
	if err != nil {
		return path
	}
	return unescaped
}

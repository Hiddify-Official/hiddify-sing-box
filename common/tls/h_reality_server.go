//go:build with_utls

package tls

// IsRealityServer reports whether a server config is REALITY.
func IsRealityServer(config ServerConfig) bool {
	if kTLS, isKTLS := config.(*KTlSServerConfig); isKTLS {
		config = kTLS.ServerConfig
	}
	_, isReality := config.(*RealityServerConfig)
	return isReality
}

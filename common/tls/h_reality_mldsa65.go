//go:build with_utls

package tls

import (
	"crypto/mldsa"
	"crypto/x509"
	"encoding/base64"
	"hash"

	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"

	utls "github.com/metacubex/utls"
)

// REALITY's authentication rests on X25519. Whoever breaks that later, with a quantum computer, could
// pass for the server. With an ML-DSA-65 key the server also signs the handshake, inside its encrypted
// certificate, and a client that knows the public key requires that. As in Xray (mldsa65Seed and
// mldsa65Verify).

func hRealityMldsa65Seed(config *utls.RealityConfig, options *option.InboundRealityOptions) error {
	if options.Mldsa65Seed == "" {
		return nil
	}
	seed, err := base64.RawURLEncoding.DecodeString(options.Mldsa65Seed)
	if err != nil {
		return E.Cause(err, "decode mldsa65_seed")
	}
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	if err != nil {
		return E.Cause(err, "invalid mldsa65_seed")
	}
	config.SignMldsa65 = func(message []byte) ([]byte, error) { return key.SignDeterministic(message, nil) }
	return nil
}

func hRealityMldsa65Verify(options *option.OutboundRealityOptions) (*mldsa.PublicKey, error) {
	if options.Mldsa65Verify == "" {
		return nil, nil
	}
	content, err := base64.RawURLEncoding.DecodeString(options.Mldsa65Verify)
	if err != nil {
		return nil, E.Cause(err, "decode mldsa65_verify")
	}
	key, err := mldsa.NewPublicKey(mldsa.MLDSA65(), content)
	if err != nil {
		return nil, E.Cause(err, "invalid mldsa65_verify")
	}
	return key, nil
}

// verifyMldsa65 continues the MAC that authenticated the certificate over both hellos, and checks the
// signature of that, which is the certificate's only extension.
func (c *realityVerifier) verifyMldsa65(mac hash.Hash, certificate *x509.Certificate) error {
	if c.mldsa65 == nil {
		return nil
	}
	if len(certificate.Extensions) == 0 {
		return errRealityMldsa65
	}
	mac.Write(c.HandshakeState.Hello.Raw)
	mac.Write(c.HandshakeState.ServerHello.Raw)
	if mldsa.Verify(c.mldsa65, mac.Sum(nil), certificate.Extensions[0].Value, nil) != nil {
		return errRealityMldsa65
	}
	return nil
}

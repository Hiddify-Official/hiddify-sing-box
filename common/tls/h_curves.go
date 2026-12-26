package tls

import "crypto/tls"

// hDefaultCurves are the key exchanges of Go's own default, named.
//
// Where none are named, Go 1.27's client adds a P-384 key to its first message, next to X25519MLKEM768,
// and leaves out the X25519 one. Making it needs a table of 1.5 MB that stays for good, which is much of
// the 50 MB iOS gives a VPN, and no browser sends it. A server that has neither the post-quantum exchange
// nor P-384 also had to ask for X25519 first: one round trip more. With names the client
// sends X25519MLKEM768 and X25519, as browsers and Go before 1.27 do. The list it offers is the same.
func hDefaultCurves(config *tls.Config) {
	if len(config.CurvePreferences) == 0 {
		config.CurvePreferences = []tls.CurveID{
			tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024,
			tls.CurveP384, tls.CurveP521, tls.X25519, tls.CurveP256,
		}
	}
}

package vmess

import "github.com/sagernet/sing-box/log"

// hSecurity is the encryption to use for a configured one. Xray took "none" and "zero" out of VMess in
// v26.12.22: its servers refuse them and close the connection, and its clients read them as "auto".
// Every VMess server takes "auto". Inbounds still accept clients with none.
func hSecurity(logger log.ContextLogger, security string) string {
	if security == "none" || security == "zero" {
		logger.Warn("vmess: security ", security, " is refused by Xray servers from v26.12.22 on, auto is used instead")
		return "auto"
	}
	return security
}

// Hiddify: Xray's mKCP config as a plain struct (Xray's is generated from protobuf), with the
// same fields and helpers. Under the Mozilla Public License 2.0, as Xray.

package kcp

// Config is the mKCP configuration, as Xray's kcp.Config.
type Config struct {
	Mtu              uint32
	Tti              uint32
	UplinkCapacity   uint32
	DownlinkCapacity uint32
	CwndMultiplier   uint32
	MaxSendingWindow uint32
	Client           bool // Hiddify: its connections are one user's, see h_send_budget.go
}

func (c *Config) GetSendingInFlightSize() uint32 {
	size := c.UplinkCapacity * 1024 * 1024 / c.Mtu / (1000 / c.Tti)
	if size < 8 {
		size = 8
	}
	return size
}

// GetSendingBufferSize is how many segments may wait for their acknowledgement.
//
// Hiddify: MaxSendingWindow counts the memory they take: a segment has a buffer of 1 KiB at least, and with the small
// MTU of xdns the window of 2 MiB held 16 MiB. And it is no more than twice what may be on the way, unless that is
// less than smallSending: the rest only waited here instead of in the app.
func (c *Config) GetSendingBufferSize() uint32 {
	size := c.MaxSendingWindow / max(c.Mtu, 1024)
	return min(size, max(2*c.GetSendingInFlightSize()*max(c.CwndMultiplier, 1), smallSending))
}

const smallSending = 256

func (c *Config) GetReceivingInFlightSize() uint32 {
	size := c.DownlinkCapacity * 1024 * 1024 / c.Mtu / (1000 / c.Tti)
	if size < 8 {
		size = 8
	}
	return size
}

package option

// H: MendOptions repairs what a line loses, for any proxy (see hiddify/mendlink). An outbound and its inbound need the
// same; off without it.
type MendOptions struct {
	Enabled  bool   `json:"enabled,omitempty"`
	Password string `json:"password,omitempty"`
}

func (o *MendOptions) IsEnabled() bool { return o != nil && o.Enabled }

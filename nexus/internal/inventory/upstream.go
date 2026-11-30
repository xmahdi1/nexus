package inventory

import "net/url"

// ProxyUpstream is a configured destination, not a discovered backend process.
// Engines retain separate identities because their collectors fail independently.
type ProxyUpstream struct {
	Engine  string `json:"engine"`
	Address string `json:"address"`
}

func configuredUpstream(engine, address string) (ProxyUpstream, bool) {
	if (engine != "nginx" && engine != "caddy") || !validProxyUpstream(address) {
		return ProxyUpstream{}, false
	}
	u, _ := url.Parse(address)
	return ProxyUpstream{Engine: engine, Address: u.String()}, true
}

func (u ProxyUpstream) key() string  { return u.Engine + " " + u.Address }
func (u ProxyUpstream) name() string { return u.Engine + " upstream " + u.Address }

type proxyUpstreamRow struct {
	ResourceID string `gorm:"primaryKey"`
	ProxyUpstream
}

func (proxyUpstreamRow) TableName() string { return "inventory_proxy_upstreams" }

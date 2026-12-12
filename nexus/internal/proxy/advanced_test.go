package proxy

import (
	"strings"
	"testing"
)

func TestAdvancedRulesRejectExpressionsAndCredentialHeaders(t *testing.T) {
	tests := map[string]func(*advancedRule){
		"path expression": func(rule *advancedRule) { rule.Routes[0].Path = "/{env.PASSWORD}" },
		"wildcard host":   func(rule *advancedRule) { rule.Domain = "*.fixture.example" },
		"upstream URI":    func(rule *advancedRule) { rule.Routes[0].Upstreams = []string{"http://127.0.0.1:8080/"} },
		"credential": func(rule *advancedRule) {
			rule.Routes[0].Headers = map[string]string{"authorization": "fixture-value"}
		},
		"credential as cache policy": func(rule *advancedRule) {
			rule.Routes[0].Headers = map[string]string{"cache-control": "fixture-value"}
		},
		"nginx active health check": func(rule *advancedRule) {
			rule.Routes[0].Health = &routeHealth{Mode: "active", Path: "/health", Interval: 5, Failures: 1}
		},
		"certificate outside lineage": func(rule *advancedRule) { rule.TLS, rule.Certificate = "certificate", "../other" },
	}
	for name, modify := range tests {
		t.Run(name, func(t *testing.T) {
			rule := advancedRule{Engine: "nginx", Domain: "fixture.example", TLS: "http", Routes: []advancedRoute{
				{Path: "/", Match: "prefix", Upstreams: []string{"127.0.0.1:8080"}},
			}}
			modify(&rule)
			if err := rule.normalize(); err == nil {
				t.Fatal("invalid setting passed validation")
			}
		})
	}
}

func TestAdvancedProxyUsesExactAndSlashBoundedPrefixMatches(t *testing.T) {
	for _, engine := range []string{"nginx", "caddy"} {
		rule := advancedRule{Engine: engine, Domain: "APP.example.test", TLS: "http", Routes: []advancedRoute{
			{Path: "/", Match: "prefix", Redirect: "/api", RedirectStatus: 302},
			{Path: "/api", Match: "prefix", Upstreams: []string{"127.0.0.1:8080"}, WebSocket: true},
		}}
		if err := rule.normalize(); err != nil {
			t.Fatal(err)
		}
		config := rule.render("abcdef1234567890")
		if rule.Domain != "app.example.test" || rule.Routes[0].Path != "/api" {
			t.Fatal("host or shared route order was not normalized")
		}
		if engine == "nginx" && (!strings.Contains(config, "location = /api") || !strings.Contains(config, "location ^~ /api/")) {
			t.Fatal("nginx path match does not distinguish slash descendants")
		}
		if engine == "caddy" && !strings.Contains(config, "path /api /api/*") {
			t.Fatal("Caddy path match does not distinguish slash descendants")
		}
	}
}

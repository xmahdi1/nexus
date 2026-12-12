package proxy

import (
	"errors"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"
)

type advancedRule struct {
	Engine      string          `json:"engine"`
	Domain      string          `json:"domain"`
	TLS         string          `json:"tls"`
	Certificate string          `json:"certificate,omitempty"`
	Routes      []advancedRoute `json:"routes"`
}

type advancedRoute struct {
	Path           string            `json:"path"`
	Match          string            `json:"match"`
	Upstreams      []string          `json:"upstreams,omitempty"`
	Balance        string            `json:"balance,omitempty"`
	ConnectTimeout int               `json:"connectTimeout,omitempty"`
	ReadTimeout    int               `json:"readTimeout,omitempty"`
	WebSocket      bool              `json:"webSocket,omitempty"`
	Health         *routeHealth      `json:"health,omitempty"`
	Headers        map[string]string `json:"headers,omitempty"`
	Redirect       string            `json:"redirect,omitempty"`
	RedirectStatus int               `json:"redirectStatus,omitempty"`
}

type routeHealth struct {
	Mode     string `json:"mode"`
	Path     string `json:"path,omitempty"`
	Interval int    `json:"interval"`
	Failures int    `json:"failures"`
}

type certificatePaths struct {
	Cert string
	Key  string
}

var (
	errAdvancedRule = errors.New("check the route, upstream, TLS and header settings")
	routePath       = regexp.MustCompile(`^/[a-zA-Z0-9._~/-]{0,159}$`)
	certName        = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{0,126}$`)
	advancedID      = regexp.MustCompile(`^[a-f0-9]{16}(?:[a-f0-9]{16})?$`)
)

func validRoutePath(value string) bool {
	return routePath.MatchString(value) &&
		(value == "/" || path.Clean(value) == strings.TrimSuffix(value, "/"))
}

func (rule *advancedRule) normalize() error {
	rule.Domain = strings.ToLower(strings.TrimSpace(rule.Domain))
	if !slices.Contains([]string{"nginx", "caddy"}, rule.Engine) || !domainRe.MatchString(rule.Domain) ||
		len(rule.Domain) > 253 || len(rule.Routes) == 0 || len(rule.Routes) > 12 {
		return errAdvancedRule
	}
	switch rule.TLS {
	case "http":
		if rule.Certificate != "" {
			return errAdvancedRule
		}
	case "automatic":
		if rule.Engine != "caddy" || rule.Certificate != "" {
			return errAdvancedRule
		}
	case "certificate":
		if !certName.MatchString(rule.Certificate) || strings.Contains(rule.Certificate, "..") || strings.HasSuffix(rule.Certificate, ".") {
			return errAdvancedRule
		}
	default:
		return errAdvancedRule
	}
	seen := map[string]bool{}
	for i := range rule.Routes {
		route := &rule.Routes[i]
		if route.Match == "prefix" && route.Path != "/" {
			route.Path = strings.TrimSuffix(route.Path, "/")
		}
		if seen[route.Path] || !validRoutePath(route.Path) ||
			(route.Match == "prefix" && path.Clean(route.Path) != route.Path) ||
			!slices.Contains([]string{"exact", "prefix"}, route.Match) {
			return errAdvancedRule
		}
		seen[route.Path] = true
		if err := route.normalize(rule.Engine); err != nil {
			return err
		}
	}
	slices.SortFunc(rule.Routes, func(a, b advancedRoute) int {
		if len(a.Path) != len(b.Path) {
			return len(b.Path) - len(a.Path)
		}
		return strings.Compare(a.Path, b.Path)
	})
	return nil
}

func (route *advancedRoute) normalize(engine string) error {
	if route.Redirect != "" {
		if !validRoutePath(route.Redirect) || route.Redirect == route.Path || len(route.Upstreams) != 0 ||
			route.Health != nil || len(route.Headers) != 0 || route.WebSocket || route.Balance != "" ||
			route.ConnectTimeout != 0 || route.ReadTimeout != 0 ||
			!slices.Contains([]int{301, 302, 307, 308}, route.RedirectStatus) {
			return errAdvancedRule
		}
		return nil
	}
	if len(route.Upstreams) == 0 || len(route.Upstreams) > 10 || route.RedirectStatus != 0 {
		return errAdvancedRule
	}
	seen := map[string]bool{}
	for i, target := range route.Upstreams {
		target = strings.ToLower(strings.TrimSpace(target))
		if seen[target] || !validTarget(target) {
			return errAdvancedRule
		}
		seen[target] = true
		route.Upstreams[i] = target
	}
	if route.Balance == "" {
		route.Balance = "round_robin"
	}
	if !slices.Contains([]string{"round_robin", "least_conn"}, route.Balance) {
		return errAdvancedRule
	}
	if route.ConnectTimeout == 0 {
		route.ConnectTimeout = 5
	}
	if route.ReadTimeout == 0 {
		route.ReadTimeout = 30
	}
	if route.ConnectTimeout < 1 || route.ConnectTimeout > 60 || route.ReadTimeout < 1 || route.ReadTimeout > 3600 {
		return errAdvancedRule
	}
	headers := map[string]string{}
	for name, value := range route.Headers {
		key := strings.ToLower(name)
		if len(headers) == 8 || headers[key] != "" || !validResponseHeader(key, value) {
			return errAdvancedRule
		}
		headers[key] = value
	}
	route.Headers = headers
	if health := route.Health; health != nil {
		if health.Interval < 1 || health.Interval > 300 || health.Failures < 1 || health.Failures > 10 {
			return errAdvancedRule
		}
		switch health.Mode {
		case "active":
			if engine != "caddy" || !validRoutePath(health.Path) || health.Failures != 1 {
				return errors.New("active health checks require Caddy and a path")
			}
		case "passive":
			if health.Path != "" {
				return errAdvancedRule
			}
		default:
			return errAdvancedRule
		}
	}
	return nil
}

func (rule advancedRule) certPaths() certificatePaths {
	if rule.TLS != "certificate" {
		return certificatePaths{}
	}
	if rule.Engine == "nginx" {
		base := "/etc/letsencrypt/live/" + rule.Certificate
		return certificatePaths{base + "/fullchain.pem", base + "/privkey.pem"}
	}
	base := "/etc/caddy/certs/" + rule.Certificate
	return certificatePaths{base + "/fullchain.pem", base + "/privkey.pem"}
}

func (rule advancedRule) render(id string) string {
	if rule.Engine == "nginx" {
		return rule.nginx(id)
	}
	return rule.caddy(id)
}

func (rule advancedRule) nginx(id string) string {
	var result strings.Builder
	if slices.ContainsFunc(rule.Routes, func(route advancedRoute) bool { return route.WebSocket }) {
		fmt.Fprintf(&result, "map $http_upgrade $nexus_upgrade_%s {\n    default upgrade;\n    '' close;\n}\n\n", id)
	}
	for i, route := range rule.Routes {
		if route.Redirect != "" {
			continue
		}
		fmt.Fprintf(&result, "upstream nexus_%s_%d {\n", id, i)
		if route.Balance == "least_conn" {
			result.WriteString("    least_conn;\n")
		}
		for _, target := range route.Upstreams {
			fmt.Fprintf(&result, "    server %s", target)
			if route.Health != nil {
				fmt.Fprintf(&result, " max_fails=%d fail_timeout=%ds", route.Health.Failures, route.Health.Interval)
			}
			result.WriteString(";\n")
		}
		result.WriteString("}\n\n")
	}
	result.WriteString("server {\n")
	if rule.TLS == "http" {
		result.WriteString("    listen 80;\n    listen [::]:80;\n")
	} else {
		paths := rule.certPaths()
		fmt.Fprintf(&result, "    listen 443 ssl;\n    listen [::]:443 ssl;\n    ssl_certificate %s;\n    ssl_certificate_key %s;\n", paths.Cert, paths.Key)
	}
	fmt.Fprintf(&result, "    server_name %s;\n", rule.Domain)
	hasFallback := false
	for i, route := range rule.Routes {
		if route.Match == "exact" || route.Path != "/" {
			fmt.Fprintf(&result, "    location = %s {\n", route.Path)
			writeNginxRoute(&result, id, i, route)
		}
		if route.Match == "prefix" {
			if route.Path == "/" {
				hasFallback = true
				result.WriteString("    location / {\n")
			} else {
				fmt.Fprintf(&result, "    location ^~ %s/ {\n", route.Path)
			}
			writeNginxRoute(&result, id, i, route)
		}
	}
	if !hasFallback {
		result.WriteString("    location / { return 404; }\n")
	}
	result.WriteString("}\n")
	return result.String()
}

func writeNginxRoute(output *strings.Builder, id string, i int, route advancedRoute) {
	defer output.WriteString("    }\n")
	if route.Redirect != "" {
		fmt.Fprintf(output, "        return %d %s;\n", route.RedirectStatus, route.Redirect)
		return
	}
	fmt.Fprintf(output, "        proxy_pass http://nexus_%s_%d;\n", id, i)
	output.WriteString("        proxy_http_version 1.1;\n        proxy_set_header Host $host;\n        proxy_set_header X-Forwarded-For $remote_addr;\n        proxy_set_header X-Forwarded-Proto $scheme;\n")
	if route.WebSocket {
		fmt.Fprintf(output, "        proxy_set_header Upgrade $http_upgrade;\n        proxy_set_header Connection $nexus_upgrade_%s;\n", id)
	}
	fmt.Fprintf(output, "        proxy_connect_timeout %ds;\n        proxy_read_timeout %ds;\n", route.ConnectTimeout, route.ReadTimeout)
	for _, name := range headerNames(route.Headers) {
		fmt.Fprintf(output, "        add_header %s %q always;\n", name, route.Headers[name])
	}
}

func (rule advancedRule) caddy(id string) string {
	var result strings.Builder
	if rule.TLS == "http" {
		result.WriteString("http://")
	}
	fmt.Fprintf(&result, "%s {\n", rule.Domain)
	if rule.TLS == "certificate" {
		paths := rule.certPaths()
		fmt.Fprintf(&result, "    tls %s %s\n", paths.Cert, paths.Key)
	}
	result.WriteString("    route {\n")
	for i, route := range rule.Routes {
		matcher := fmt.Sprintf("@nexus_%s_%d", id, i)
		pathList := route.Path
		if route.Match == "prefix" && route.Path == "/" {
			pathList = "/*"
		} else if route.Match == "prefix" {
			pathList += " " + route.Path + "/*"
		}
		fmt.Fprintf(&result, "        %s path %s\n        handle %s {\n", matcher, pathList, matcher)
		if route.Redirect != "" {
			fmt.Fprintf(&result, "            redir * %s %d\n", route.Redirect, route.RedirectStatus)
		} else {
			writeCaddyRoute(&result, matcher+"_ws", route)
		}
		result.WriteString("        }\n")
	}
	result.WriteString("        respond 404\n    }\n}\n")
	return result.String()
}

func writeCaddyRoute(output *strings.Builder, matcher string, route advancedRoute) {
	if !route.WebSocket {
		fmt.Fprintf(output, "            %s header Upgrade websocket\n            respond %s 426\n", matcher, matcher)
	}
	for _, name := range headerNames(route.Headers) {
		fmt.Fprintf(output, "            header %s %q\n", name, route.Headers[name])
	}
	fmt.Fprintf(output, "            reverse_proxy %s {\n                lb_policy %s\n", strings.Join(route.Upstreams, " "), route.Balance)
	fmt.Fprintf(output, "                transport http {\n                    dial_timeout %ds\n                    response_header_timeout %ds\n                }\n", route.ConnectTimeout, route.ReadTimeout)
	if health := route.Health; health != nil {
		if health.Mode == "active" {
			fmt.Fprintf(output, "                health_uri %s\n                health_interval %ds\n", health.Path, health.Interval)
		} else {
			fmt.Fprintf(output, "                fail_duration %ds\n                max_fails %d\n", health.Interval, health.Failures)
		}
	}
	output.WriteString("            }\n")
}

func headerNames(headers map[string]string) []string {
	names := make([]string, 0, len(headers))
	for name := range headers {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

var cacheAge = regexp.MustCompile(`^(?:s-maxage|max-age)=[0-9]{1,8}$`)

func validResponseHeader(name, value string) bool {
	switch name {
	case "x-content-type-options":
		return value == "nosniff"
	case "x-frame-options":
		return value == "DENY" || value == "SAMEORIGIN"
	case "referrer-policy":
		return slices.Contains([]string{"no-referrer", "same-origin", "strict-origin", "strict-origin-when-cross-origin"}, value)
	case "cache-control":
		parts := strings.Split(value, ",")
		if len(parts) > 8 || len(value) > 160 {
			return false
		}
		for _, part := range parts {
			directive := strings.TrimSpace(part)
			if !cacheAge.MatchString(directive) && !slices.Contains(
				[]string{"public", "private", "no-store", "no-cache", "must-revalidate", "immutable"}, directive,
			) {
				return false
			}
		}
		return true
	}
	return false
}

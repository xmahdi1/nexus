package templates

import (
	"net"
	"strconv"
	"strings"
	"time"
)

func overridePorts(input []portOverride) ([]portOverride, error) {
	if len(input) > 20 {
		return nil, errAdvancedOptions
	}
	ports := make([]portOverride, 0, len(input))
	for _, port := range input {
		published, err := strconv.Atoi(port.Published)
		if err != nil || strconv.Itoa(published) != port.Published || published < 1 || published > 65535 || port.Target < 1 || port.Target > 65535 {
			return nil, errAdvancedOptions
		}
		if port.HostIP == "" {
			port.HostIP = "127.0.0.1"
		}
		if port.Protocol == "" {
			port.Protocol = "tcp"
		}
		if net.ParseIP(port.HostIP) == nil || (port.Protocol != "tcp" && port.Protocol != "udp") {
			return nil, errAdvancedOptions
		}
		ports = append(ports, port)
	}
	return ports, nil
}

func mergeEnvironment(base any, add map[string]string) (map[string]any, error) {
	values := make(map[string]any, len(add))
	switch current := base.(type) {
	case map[string]any:
		for key, value := range current {
			if !envName.MatchString(key) {
				return nil, errAdvancedRecipe
			}
			switch value.(type) {
			case string, int, int64, uint64, float64, bool:
				values[key] = value
			default:
				return nil, errAdvancedRecipe
			}
		}
	case []any:
		for _, field := range current {
			entry, _ := field.(string)
			name, value, found := strings.Cut(entry, "=")
			if !found || !envName.MatchString(name) {
				return nil, errAdvancedRecipe
			}
			values[name] = value
		}
	case nil:
	default:
		return nil, errAdvancedRecipe
	}
	if len(add) > 40 {
		return nil, errAdvancedOptions
	}
	for key, value := range add {
		if !envName.MatchString(key) || len(value) > 4096 || strings.ContainsRune(value, 0) {
			return nil, errAdvancedOptions
		}
		values[key] = strings.ReplaceAll(value, "$", "$$")
	}
	return values, nil
}

func checkedHealth(h healthOverride) (healthOverride, error) {
	if len(h.Test) < 2 || h.Test[0] != "CMD" || !validArguments(h.Test) || h.Retries < 0 || h.Retries > 20 {
		return h, errAdvancedOptions
	}
	for _, value := range []string{h.Interval, h.Timeout} {
		if value == "" {
			continue
		}
		if d, err := time.ParseDuration(value); err != nil || d < time.Second || d > 5*time.Minute {
			return h, errAdvancedOptions
		}
	}
	h.Test = literalArguments(h.Test)
	return h, nil
}

package templates

import (
	"errors"
	"io"
	"math"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"

	"go.yaml.in/yaml/v3"
)

const maxInstallRecipe = 64 << 10

var (
	errAdvancedRecipe  = errors.New("advanced install needs a self-contained Compose recipe with project-local storage and networking")
	errAdvancedOptions = errors.New("invalid service overrides; check the field names, ports, resource limits and mount paths")
	composeName        = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,62}$`)
	composeVariable    = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}`)
	imageRef           = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._:/-]*(?:@sha256:[a-f0-9]{64})?$`)
	envName            = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)
	memoryLimit        = regexp.MustCompile(`^[1-9][0-9]{0,5}[kKmMgG]$`)
)

type portOverride struct {
	HostIP    string `yaml:"host_ip,omitempty"`
	Published string `yaml:"published"`
	Target    int    `yaml:"target"`
	Protocol  string `yaml:"protocol,omitempty"`
}

type volumeOverride struct {
	Source   string `yaml:"source"`
	Target   string `yaml:"target"`
	ReadOnly bool   `yaml:"read_only,omitempty"`
}

type healthOverride struct {
	Test     []string `yaml:"test"`
	Interval string   `yaml:"interval,omitempty"`
	Timeout  string   `yaml:"timeout,omitempty"`
	Retries  int      `yaml:"retries,omitempty"`
}

type serviceOverrides struct {
	Image       string            `yaml:"image,omitempty"`
	Command     *[]string         `yaml:"command,omitempty"`
	Ports       *[]portOverride   `yaml:"ports,omitempty"`
	Environment map[string]string `yaml:"environment,omitempty"`
	Volumes     *[]volumeOverride `yaml:"volumes,omitempty"`
	Networks    *[]string         `yaml:"networks,omitempty"`
	Restart     string            `yaml:"restart,omitempty"`
	Health      *healthOverride   `yaml:"healthcheck,omitempty"`
	CPUs        *float64          `yaml:"cpus,omitempty"`
	Memory      string            `yaml:"mem_limit,omitempty"`
}

type advancedRecipe struct {
	Base     string
	Compose  string
	Before   string
	After    string
	Services []string
	Changes  []string
}

func buildAdvancedRecipe(template, service, options string, variables map[string]string) (advancedRecipe, error) {
	root, err := singleMapping(template, maxInstallRecipe)
	if err != nil {
		return advancedRecipe{}, errAdvancedRecipe
	}
	if !substituteTemplate(root, variables) {
		return advancedRecipe{}, errAdvancedRecipe
	}
	var recipe map[string]any
	if root.Decode(&recipe) != nil || !localRecipe(recipe) {
		return advancedRecipe{}, errAdvancedRecipe
	}
	services, _ := recipe["services"].(map[string]any)
	names := make([]string, 0, len(services))
	for name := range services {
		names = append(names, name)
	}
	sort.Strings(names)
	base, err := yaml.Marshal(recipe)
	if err != nil || len(base) > maxInstallRecipe {
		return advancedRecipe{}, errAdvancedRecipe
	}
	result := advancedRecipe{Base: string(base), Services: names, Before: visibleRecipe(services, "", nil)}
	if strings.TrimSpace(options) == "" {
		return result, nil
	}
	target, ok := services[service].(map[string]any)
	if !ok || !composeName.MatchString(service) {
		return advancedRecipe{}, errors.New("choose a service in this template")
	}
	patch, err := readOverrides(options)
	if err != nil {
		return advancedRecipe{}, err
	}
	fields, err := applyOverrides(recipe, target, patch)
	if err != nil {
		return advancedRecipe{}, err
	}
	data, err := yaml.Marshal(recipe)
	if err != nil || len(data) > maxInstallRecipe || string(data) == result.Base {
		return advancedRecipe{}, errors.New("enter an override that changes this service")
	}
	result.Compose = string(data)
	result.After = visibleRecipe(services, service, fields)
	for field := range fields {
		result.Changes = append(result.Changes, field)
	}
	sort.Strings(result.Changes)
	return result, nil
}

func singleMapping(text string, limit int) (*yaml.Node, error) {
	if len(text) > limit {
		return nil, errAdvancedOptions
	}
	reader := yaml.NewDecoder(strings.NewReader(text))
	var root, next yaml.Node
	if reader.Decode(&root) != nil || reader.Decode(&next) != io.EOF || len(root.Content) != 1 ||
		root.Content[0].Kind != yaml.MappingNode || !plainYAML(root.Content[0], 0) {
		return nil, errAdvancedOptions
	}
	return root.Content[0], nil
}

func plainYAML(node *yaml.Node, depth int) bool {
	if depth > 32 || node.Anchor != "" || node.Kind == yaml.AliasNode || node.Style&yaml.TaggedStyle != 0 {
		return false
	}
	if node.Kind == yaml.MappingNode {
		seen := map[string]bool{}
		for i := 0; i+1 < len(node.Content); i += 2 {
			key := node.Content[i]
			if key.Kind != yaml.ScalarNode || key.Tag != "!!str" || seen[key.Value] {
				return false
			}
			seen[key.Value] = true
		}
	}
	for _, child := range node.Content {
		if !plainYAML(child, depth+1) {
			return false
		}
	}
	return true
}

// Expand template variables inside values after parsing, so text entered in a
// variable field cannot add a YAML key or a service. Escape literal dollars for Compose.
func substituteTemplate(node *yaml.Node, variables map[string]string) bool {
	if node.Kind == yaml.ScalarNode && node.Tag == "!!str" {
		withoutVars := composeVariable.ReplaceAllString(node.Value, "")
		if strings.Contains(withoutVars, "$") {
			return false
		}
		node.Value = composeVariable.ReplaceAllStringFunc(node.Value, func(match string) string {
			return strings.ReplaceAll(variables[match[2:len(match)-1]], "$", "$$")
		})
		return true
	}
	for i, child := range node.Content {
		if node.Kind == yaml.MappingNode && i%2 == 0 {
			if strings.Contains(child.Value, "$") {
				return false
			}
			continue
		}
		if !substituteTemplate(child, variables) {
			return false
		}
	}
	return true
}

func localRecipe(recipe map[string]any) bool {
	for key := range recipe {
		if !slices.Contains([]string{"version", "services", "volumes", "networks"}, key) {
			return false
		}
	}
	for _, key := range []string{"volumes", "networks"} {
		if recipe[key] == nil {
			continue
		}
		resources, ok := recipe[key].(map[string]any)
		if !ok {
			return false
		}
		for name, resource := range resources {
			options, ok := resource.(map[string]any)
			if !composeName.MatchString(name) || (resource != nil && (!ok || len(options) != 0)) {
				return false
			}
		}
	}
	services, ok := recipe["services"].(map[string]any)
	if !ok || len(services) == 0 || len(services) > 40 {
		return false
	}
	for name, value := range services {
		fields, ok := value.(map[string]any)
		if !ok || !composeName.MatchString(name) || fields["image"] == nil {
			return false
		}
		for key := range fields {
			if !slices.Contains([]string{"image", "container_name", "ports", "volumes", "networks", "environment", "command", "entrypoint", "depends_on", "restart", "healthcheck", "cpus", "mem_limit", "user", "working_dir", "read_only", "init"}, key) {
				return false
			}
		}
		if !localMounts(fields["volumes"]) {
			return false
		}
		if _, err := mergeEnvironment(fields["environment"], nil); err != nil {
			return false
		}
	}
	return true
}

func localMounts(raw any) bool {
	if raw == nil {
		return true
	}
	mounts, ok := raw.([]any)
	if !ok {
		return false
	}
	for _, item := range mounts {
		switch mount := item.(type) {
		case string:
			parts := strings.Split(mount, ":")
			if len(parts) < 2 || len(parts) > 3 || !composeName.MatchString(parts[0]) || !containerPath(parts[1]) ||
				(len(parts) == 3 && parts[2] != "ro" && parts[2] != "rw") {
				return false
			}
		case map[string]any:
			for key := range mount {
				if !slices.Contains([]string{"type", "source", "target", "read_only"}, key) {
					return false
				}
			}
			name, _ := mount["source"].(string)
			target, _ := mount["target"].(string)
			if mount["type"] != "volume" || !composeName.MatchString(name) || !containerPath(target) {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func containerPath(value string) bool {
	return len(value) <= 200 && value != "/" && strings.HasPrefix(value, "/") &&
		path.Clean(value) == value && !strings.ContainsAny(value, "\x00\r\n:$")
}

func readOverrides(text string) (serviceOverrides, error) {
	var o serviceOverrides
	if _, err := singleMapping(text, 24<<10); err != nil {
		return o, err
	}
	reader := yaml.NewDecoder(strings.NewReader(text))
	reader.KnownFields(true)
	if reader.Decode(&o) != nil {
		return o, errAdvancedOptions
	}
	return o, nil
}

func applyOverrides(recipe, service map[string]any, o serviceOverrides) (map[string]any, error) {
	fields := map[string]any{}
	set := func(key string, value, visible any) {
		service[key], fields[key] = value, visible
	}
	if o.Image != "" {
		if len(o.Image) > 255 || !imageRef.MatchString(o.Image) {
			return nil, errAdvancedOptions
		}
		set("image", o.Image, o.Image)
	}
	if o.Command != nil {
		if !validArguments(*o.Command) {
			return nil, errAdvancedOptions
		}
		set("command", literalArguments(*o.Command), "[reviewed arguments]")
	}
	if o.Ports != nil {
		ports, err := overridePorts(*o.Ports)
		if err != nil {
			return nil, err
		}
		set("ports", ports, ports)
	}
	if len(o.Environment) > 0 {
		environment, err := mergeEnvironment(service["environment"], o.Environment)
		if err != nil {
			return nil, err
		}
		set("environment", environment, "[values hidden]")
	}
	if o.Volumes != nil {
		if len(*o.Volumes) > 20 {
			return nil, errAdvancedOptions
		}
		mounts := make([]map[string]any, 0, len(*o.Volumes))
		for _, volume := range *o.Volumes {
			if !composeName.MatchString(volume.Source) || !containerPath(volume.Target) {
				return nil, errAdvancedOptions
			}
			declare(recipe, "volumes", volume.Source)
			mounts = append(mounts, map[string]any{"type": "volume", "source": volume.Source, "target": volume.Target, "read_only": volume.ReadOnly})
		}
		set("volumes", mounts, mounts)
	}
	if o.Networks != nil {
		if len(*o.Networks) > 12 {
			return nil, errAdvancedOptions
		}
		for _, network := range *o.Networks {
			if !composeName.MatchString(network) {
				return nil, errAdvancedOptions
			}
			declare(recipe, "networks", network)
		}
		set("networks", *o.Networks, *o.Networks)
	}
	if o.Restart != "" {
		if !slices.Contains([]string{"no", "always", "unless-stopped", "on-failure"}, o.Restart) {
			return nil, errAdvancedOptions
		}
		set("restart", o.Restart, o.Restart)
	}
	if o.Health != nil {
		health, err := checkedHealth(*o.Health)
		if err != nil {
			return nil, err
		}
		set("healthcheck", health, "[reviewed health check]")
	}
	if o.CPUs != nil {
		if math.IsNaN(*o.CPUs) || *o.CPUs < 0.01 || *o.CPUs > 128 {
			return nil, errAdvancedOptions
		}
		set("cpus", *o.CPUs, *o.CPUs)
	}
	if o.Memory != "" {
		if !memoryLimit.MatchString(o.Memory) {
			return nil, errAdvancedOptions
		}
		set("mem_limit", o.Memory, o.Memory)
	}
	return fields, nil
}

func validArguments(values []string) bool {
	if len(values) > 32 {
		return false
	}
	for _, value := range values {
		if len(value) > 1024 || strings.ContainsRune(value, 0) {
			return false
		}
	}
	return true
}

func literalArguments(values []string) []string {
	out := make([]string, len(values))
	for i, value := range values {
		out[i] = strings.ReplaceAll(value, "$", "$$")
	}
	return out
}

func declare(recipe map[string]any, group, name string) {
	resources, _ := recipe[group].(map[string]any)
	if resources == nil {
		resources = map[string]any{}
		recipe[group] = resources
	}
	if _, ok := resources[name]; !ok {
		resources[name] = map[string]any{}
	}
}

// Preview never echoes inherited template values or any effective command, health or environment values.
func visibleRecipe(services map[string]any, chosen string, fields map[string]any) string {
	visible := map[string]any{}
	for name, value := range services {
		definition := map[string]any{}
		for field := range value.(map[string]any) {
			definition[field] = "[from template]"
		}
		if name == chosen {
			for field, value := range fields {
				definition[field] = value
			}
		}
		visible[name] = definition
	}
	redacted, _ := yaml.Marshal(map[string]any{"services": visible})
	return string(redacted)
}

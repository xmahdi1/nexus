package composerelease

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"errors"
	"io"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/xmahdi1/nexus/internal/githubactions"
	"go.yaml.in/yaml/v3"
)

const maxRecipe = 64 << 10

var ErrRecipe = errors.New("reviewed Compose recipe changed or uses unsupported features")

var (
	appName     = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9-]{0,63}$`)
	serviceName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,62}$`)
	digest      = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
	imageName   = regexp.MustCompile(`^[a-z0-9]+(?:[.-][a-z0-9]+)*(?::[0-9]{1,5})?(?:/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*)+$`)
)

//go:embed worker.py
var worker string

//go:embed app_config.py
var appConfigWorker string

type Release struct {
	Directory     string       `json:"directory"`
	Service       string       `json:"service"`
	Revision      string       `json:"revision"`
	Image         string       `json:"image"`
	RequireHealth bool         `json:"requireHealth,omitempty"`
	Attestation   *Attestation `json:"attestation,omitempty"`
}

type Attestation struct {
	Scope  githubactions.WorkflowScope `json:"scope"`
	Commit string                      `json:"commit,omitempty"`
}

var sourceCommit = regexp.MustCompile(`^[a-f0-9]{40}$`)

func (r Release) Valid() bool {
	repository, pinned, ok := strings.Cut(r.Image, "@")
	attestationBound := r.Attestation == nil || (r.Attestation.Scope.Valid() && (r.Attestation.Commit == "" || sourceCommit.MatchString(r.Attestation.Commit)))
	return attestationBound && ValidDirectory(r.Directory) &&
		serviceName.MatchString(r.Service) && digest.MatchString(r.Revision) &&
		ok && len(repository) <= 255 && imageName.MatchString(repository) && digest.MatchString(pinned)
}

func ValidDirectory(directory string) bool {
	return path.Dir(directory) == "/opt/nexus-apps" && path.Clean(directory) == directory && appName.MatchString(path.Base(directory))
}

func Command(readOnly bool) string {
	mode := "apply"
	if readOnly {
		mode = "read"
	}
	return command(mode)
}

func InspectCommand() string { return command("inspect") }

func ConfigCommand(mode string) string {
	source := strings.Replace(worker, "\nif __name__ == ", "\n"+appConfigWorker+"\nif __name__ == ", 1)
	return remotePython(source) + " 'config-" + strings.ReplaceAll(mode, "'", `'"'"'`) + "'"
}

func command(mode string) string {
	return remotePython(worker) + " " + mode
}

func remotePython(source string) string {
	return "/usr/bin/python3 -I -S -c '" + strings.ReplaceAll(source, "'", `'"'"'`) + "'"
}

type RecipeSummary struct {
	Revision string   `json:"revision"`
	Services []string `json:"services"`
}

// Summarize exposes only eligible service names and the reviewed byte digest.
func Summarize(data []byte) (RecipeSummary, error) {
	services := recipeServices(data)
	if services == nil || len(services.Content) > 200 {
		return RecipeSummary{}, ErrRecipe
	}
	names := []string{}
	for i := 0; i+1 < len(services.Content); i += 2 {
		name := services.Content[i].Value
		if serviceName.MatchString(name) && imageService(services.Content[i+1]) {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	sum := sha256.Sum256(data)
	return RecipeSummary{Revision: "sha256:" + hex.EncodeToString(sum[:]), Services: names}, nil
}

// Validate accepts a single self-contained recipe. Inspect YAML nodes without
// resolving aliases, and reject dynamic Compose directives before sending it to
// Docker. The worker checks the same bytes again immediately before rollout.
func (r Release) Validate(data []byte) error {
	sum := sha256.Sum256(data)
	if !r.Valid() || r.Revision != "sha256:"+hex.EncodeToString(sum[:]) {
		return ErrRecipe
	}
	services := recipeServices(data)
	if services == nil || !imageService(value(services, r.Service)) {
		return ErrRecipe
	}
	return nil
}

func recipeServices(data []byte) *yaml.Node {
	if len(data) > maxRecipe {
		return nil
	}
	decoder := yaml.NewDecoder(strings.NewReader(string(data)))
	var root, trailing yaml.Node
	if decoder.Decode(&root) != nil || len(root.Content) != 1 || decoder.Decode(&trailing) != io.EOF {
		return nil
	}
	doc := root.Content[0]
	if doc.Kind != yaml.MappingNode || !selfContained(doc, 0) {
		return nil
	}
	services := value(doc, "services")
	if services == nil || services.Kind != yaml.MappingNode {
		return nil
	}
	return services
}

func imageService(service *yaml.Node) bool {
	return service != nil && service.Kind == yaml.MappingNode && value(service, "build") == nil && value(service, "image") != nil
}

func value(node *yaml.Node, key string) *yaml.Node {
	for i := 0; i+1 < len(node.Content); i += 2 {
		if node.Content[i].Value == key {
			return node.Content[i+1]
		}
	}
	return nil
}

func selfContained(node *yaml.Node, depth int) bool {
	if depth > 64 || node.Kind == yaml.AliasNode || strings.HasPrefix(node.Tag, "!") && !strings.HasPrefix(node.Tag, "!!") {
		return false
	}
	if node.Kind == yaml.MappingNode {
		seen := map[string]bool{}
		for i := 0; i < len(node.Content); i += 2 {
			key := node.Content[i]
			if key.Kind != yaml.ScalarNode || key.Tag != "!!str" || seen[key.Value] {
				return false
			}
			seen[key.Value] = true
			switch key.Value {
			case "include", "extends", "env_file", "label_file", "provider", "post_start", "pre_stop":
				return false
			}
			if !selfContained(node.Content[i+1], depth+1) {
				return false
			}
		}
	} else {
		for _, child := range node.Content {
			if !selfContained(child, depth+1) {
				return false
			}
		}
	}
	return true
}

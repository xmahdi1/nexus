package templates

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"slices"
	"strings"

	"github.com/xmahdi1/nexus/internal/auth"
	"github.com/xmahdi1/nexus/internal/models"
	"go.yaml.in/yaml/v3"
	"gorm.io/gorm"
)

var errConfigDrift = errors.New("the saved recipe changed outside Nexus")

func readAppRecipe(data []byte, managed bool) (map[string]any, error) {
	root, err := singleMapping(string(data), maxInstallRecipe)
	if err != nil || !literalCompose(root) {
		return nil, errAdvancedRecipe
	}
	var recipe map[string]any
	if root.Decode(&recipe) != nil {
		return nil, errAdvancedRecipe
	}
	if managed {
		// Managed definitions are regenerated from encrypted source bindings.
		delete(recipe, "secrets")
		for _, raw := range serviceMap(recipe) {
			if service, ok := raw.(map[string]any); ok {
				delete(service, "secrets")
			}
		}
	}
	if !localRecipe(recipe) {
		return nil, errAdvancedRecipe
	}
	return recipe, nil
}

func literalCompose(node *yaml.Node) bool {
	if node.Kind == yaml.ScalarNode && strings.Contains(strings.ReplaceAll(node.Value, "$$", ""), "$") {
		return false
	}
	for _, child := range node.Content {
		if !literalCompose(child) {
			return false
		}
	}
	return true
}

func serviceMap(recipe map[string]any) map[string]any {
	services, _ := recipe["services"].(map[string]any)
	return services
}

func (h *Handler) prepareConfig(ctx context.Context, access *auth.Access, app models.DeployedApp, observed hostConfig, input configInput) (advancedRecipe, configSnapshot, error) {
	var preview advancedRecipe
	current := observed.Services[input.Service]
	snapshot := configSnapshot{
		App: app.ID, Previous: observed.Recipe, PreviousImage: current.Image, PreviousID: current.ID,
		Bindings: serviceSecrets{}, PreviousBindings: serviceSecrets{},
	}
	latest, err := h.activeConfig(app.ID)
	managed := err == nil
	if managed {
		old, err := h.openConfig(latest)
		if err != nil || !bytes.Equal(old.Recipe, observed.Recipe) {
			return preview, snapshot, errConfigDrift
		}
		snapshot.PreviousBindings = old.Bindings
		for service, bindings := range old.Bindings {
			snapshot.Bindings[service] = bindings
		}
	} else if !errors.Is(err, gorm.ErrRecordNotFound) {
		return preview, snapshot, errors.New("configuration history is unavailable")
	} else if saved, ok := h.savedInstall(app); !ok || (saved.Version == 1 && saved.Compose != string(observed.Recipe)) {
		return preview, snapshot, errConfigDrift
	}

	recipe, err := readAppRecipe(observed.Recipe, managed)
	if err != nil {
		return preview, snapshot, err
	}
	services := serviceMap(recipe)
	target, ok := services[input.Service].(map[string]any)
	if !ok {
		return preview, snapshot, errors.New("the service is missing from this recipe")
	}
	preview.Before = visibleRecipe(services, "", nil)
	fields := map[string]any{}
	previousImage := target["image"]
	if input.Rollback != "" {
		var row configRevision
		if input.Overrides != "" || input.Bindings != nil ||
			h.db.WithContext(ctx).Where("app_id=? AND id=? AND service=? AND state='applied'", app.ID, input.Rollback, input.Service).First(&row).Error != nil {
			return preview, snapshot, errors.New("choose a saved revision for this service")
		}
		past, err := h.openConfig(row)
		if err != nil {
			return preview, snapshot, err
		}
		oldRecipe, err := readAppRecipe(past.Previous, true)
		if err != nil {
			return preview, snapshot, err
		}
		previous, found := serviceMap(oldRecipe)[input.Service].(map[string]any)
		if !found || !reflect.DeepEqual(previous["volumes"], target["volumes"]) {
			return preview, snapshot, errors.New("rollback would change the service's saved volumes")
		}
		for key, value := range previous {
			if !reflect.DeepEqual(value, target[key]) {
				fields[key] = "[previous value]"
			}
		}
		snapshot.Bindings[input.Service] = past.PreviousBindings[input.Service]
		services[input.Service] = previous
		target = previous
		if !slices.Contains(observed.ImageOverrides, input.Service) {
			snapshot.Image = past.PreviousImage
		}
	} else {
		if strings.TrimSpace(input.Overrides) != "" {
			options, err := readOverrides(input.Overrides)
			if err != nil {
				return preview, snapshot, err
			}
			if options.Volumes != nil {
				return preview, snapshot, errors.New("existing volume mappings are preserved during configuration changes")
			}
			if options.Image != "" && (!strings.Contains(options.Image, "@sha256:") || slices.Contains(observed.ImageOverrides, input.Service)) {
				return preview, snapshot, errors.New("use a pinned image digest, or update an image managed by CI/CD from Deployment proposals")
			}
			fields, err = applyOverrides(recipe, target, options)
			if err != nil {
				return preview, snapshot, err
			}
			snapshot.Image = options.Image
		}
		if input.Bindings != nil {
			snapshot.Bindings[input.Service] = *input.Bindings
		}
	}
	if slices.Contains(observed.ImageOverrides, input.Service) && !reflect.DeepEqual(previousImage, target["image"]) {
		return preview, snapshot, errors.New("the pipeline manages this service's image")
	}
	if err := h.appSecretsAllowed(access, app, snapshot.Bindings[input.Service]); err != nil {
		return preview, snapshot, err
	}
	if !reflect.DeepEqual(snapshot.PreviousBindings[input.Service], snapshot.Bindings[input.Service]) {
		fields["secrets"] = "[private file references]"
	}
	if len(fields) == 0 && snapshot.Image == "" {
		return preview, snapshot, errors.New("enter a configuration change")
	}
	preview.After = visibleRecipe(services, input.Service, fields)
	addSecretFiles(recipe, app, snapshot.Bindings)
	snapshot.Recipe, err = yaml.Marshal(recipe)
	if err != nil || len(snapshot.Recipe) > maxInstallRecipe {
		return preview, snapshot, errors.New("the updated recipe is too large")
	}
	return preview, snapshot, nil
}

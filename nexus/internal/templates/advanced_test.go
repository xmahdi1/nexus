package templates

import (
	"os/exec"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"
)

const installOverrides = `image: postgres:17-alpine
ports:
  - published: "15432"
    target: 5432
environment:
  EXTRA: "override-$TOKEN"
volumes:
  - source: appdata
    target: /var/lib/postgresql/data
networks: [private]
restart: unless-stopped
healthcheck:
  test: [CMD, pg_isready]
  interval: 10s
cpus: 0.5
mem_limit: 256m
`

func TestAdvancedRecipeKeepsOtherServicesAndHidesSecrets(t *testing.T) {
	template := `services:
  db:
    image: postgres:16-alpine
    environment:
      - POSTGRES_PASSWORD=${PASSWORD}
  cache:
    image: redis:7-alpine
`
	vars := map[string]string{"PASSWORD": "template-$PRIVATE\nprivileged: true"}
	recipe, err := buildAdvancedRecipe(template, "db", installOverrides, vars)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(recipe.Before+recipe.After, "PRIVATE") || strings.Contains(recipe.Before+recipe.After, "TOKEN") || !strings.Contains(recipe.After, "127.0.0.1") {
		t.Fatal("unsafe or incomplete preview")
	}
	var model struct{ Services map[string]map[string]any }
	if err := yaml.Unmarshal([]byte(recipe.Compose), &model); err != nil {
		t.Fatal(err)
	}
	if len(model.Services["cache"]) != 1 || model.Services["cache"]["image"] != "redis:7-alpine" {
		t.Fatal("unrelated service changed")
	}
	env, _ := model.Services["db"]["environment"].(map[string]any)
	if env["POSTGRES_PASSWORD"] != "template-$$PRIVATE\nprivileged: true" || env["EXTRA"] != "override-$$TOKEN" {
		t.Fatal("literal values or inherited environment were changed")
	}
}

func TestAdvancedRecipeRejectsOutsideResources(t *testing.T) {
	valid := "services:\n  web: {image: alpine:3.24}\n"
	for _, template := range []string{
		"include: [connection.yml]\n" + valid,
		"services: {web: {image: alpine, privileged: true}}",
		"services: {web: {image: alpine, volumes: ['/var/run/docker.sock:/data']}}",
		"services: {web: {image: alpine, environment: [PASSWORD]}}",
		"services: {web: {image: alpine, environment: {PASSWORD: !!binary JHtQQVNTV09SRH0=}}}",
		"services: {web: {image: alpine, environment: {PASSWORD: [literal]}}}",
		"volumes: {data: {external: true}}\n" + valid,
		"services: {web: {image: alpine, networks: [external]}}\nnetworks: {external: {external: true}}",
	} {
		if _, err := buildAdvancedRecipe(template, "web", "image: alpine:3.24", nil); err == nil {
			t.Fatal("unsupported recipe accepted")
		}
	}
	for _, override := range []string{
		"privileged: true", "volumes: [{source: '../data', target: /data}]", "network_mode: host",
		"cpus: .nan", "ports: [{published: 99999, target: 80}]", "mem_limit: 0", "env_file: .env",
		"image: alpine:3.24\nimage: redis:7", "image: &asset alpine:3.24\ncommand: [*asset]",
	} {
		if _, err := buildAdvancedRecipe(valid, "web", override, nil); err == nil {
			t.Fatal("unsupported override accepted", override)
		}
	}
}

func TestAdvancedReviewBindsExactRecipeToSessionAndHost(t *testing.T) {
	h := &Handler{encKey: make([]byte, 32)}
	input := installRequest{TemplateID: "fixture", AppName: "example", Service: "db", Overrides: installOverrides, Variables: map[string]string{"PASSWORD": "synthetic"}}
	recipe := advancedRecipe{Base: "before", Compose: "after"}
	now := time.Now()
	input.Review = h.installReview("session", "server", input, recipe, now.Add(reviewWindow).Unix())
	if !h.validInstallReview("session", "server", input, recipe, now) || h.validInstallReview("other", "server", input, recipe, now) || h.validInstallReview("session", "other", input, recipe, now) || h.validInstallReview("session", "server", input, recipe, now.Add(reviewWindow)) {
		t.Fatal("review authority lost")
	}
	input.Variables["PASSWORD"] = "changed"
	if h.validInstallReview("session", "server", input, recipe, now) {
		t.Fatal("changed input used the existing review")
	}
}

func TestAdvancedRecipeMatchesDockerCompose(t *testing.T) {
	if err := exec.CommandContext(t.Context(), "docker", "compose", "version").Run(); err != nil {
		t.Skip("Docker Compose is required for this fixture")
	}
	template := CatalogMap()["postgresql"]
	vars := map[string]string{"PORT": "5432", "DB_USER": "example", "DB_NAME": "example", "DB_PASSWORD": "literal-$password"}
	recipe, err := buildAdvancedRecipe(template.Compose, "postgres", installOverrides, vars)
	if err != nil {
		t.Fatal(err)
	}
	command := exec.CommandContext(t.Context(), "docker", "compose", "--env-file", "/dev/null", "--project-name", "nexus-preview-fixture", "-f", "-", "config", "--quiet")
	command.Stdin = strings.NewReader(recipe.Compose)
	if out, err := command.CombinedOutput(); err != nil {
		t.Fatalf("Compose rejected the synthetic fixture: %v %s", err, out)
	}
}

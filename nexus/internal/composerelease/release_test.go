package composerelease

import (
	"crypto/sha256"
	"fmt"
	"os/exec"
	"strings"
	"testing"
)

func TestReviewedRecipeIsBoundAndSelfContained(t *testing.T) {
	const base = "services:\n  web:\n    image: ghcr.io/example/web:old\n"
	release := Release{Directory: "/opt/nexus-apps/example", Service: "web", Image: "ghcr.io/example/web@sha256:" + strings.Repeat("a", 64)}
	release.Revision = fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(base)))
	if err := release.Validate([]byte(base)); err != nil {
		t.Fatal(err)
	}
	if err := release.Validate([]byte(base + "# changed")); err == nil {
		t.Fatal("reviewed bytes changed")
	}
	for _, source := range []string{
		"include: fixture.yml\n" + base,
		base + "    extends: {file: fixture.yml, service: other}\n",
		base + "    env_file: [changed.env]\n",
		base + "    provider: {type: external}\n",
		base + "    build: .\n",
		base + "  web: {image: another}\n",
		base + "---\n" + base,
		base + "---\nservices: [\n",
		strings.Replace(base, "image:", "image: !override", 1),
		"x-fixture: &copy {image: old}\nservices: {web: *copy}\n",
	} {
		release.Revision = fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(source)))
		if err := release.Validate([]byte(source)); err == nil {
			t.Fatal("unsupported Compose input accepted", source)
		}
	}
}

func TestWorkerRolloutFixture(t *testing.T) {
	out, err := exec.CommandContext(t.Context(), "python3", "-I", "-B", "worker_test.py").CombinedOutput()
	if err != nil {
		t.Fatal(string(out), err)
	}
}

func TestRecipeSummaryReturnsOnlyEligibleNamesAndRevision(t *testing.T) {
	data := []byte("services:\n  web: {image: ghcr.io/example/web:old, environment: {TOKEN: synthetic}}\n  api: {image: ghcr.io/example/api:old}\n  build: {build: .}\n")
	got, err := Summarize(data)
	if err != nil || got.Revision != fmt.Sprintf("sha256:%x", sha256.Sum256(data)) || strings.Join(got.Services, ",") != "api,web" {
		t.Fatal(got, err)
	}
	if _, err := Summarize([]byte("include: [other.yml]\nservices: {}\n")); err == nil {
		t.Fatal("dynamic recipe was accepted")
	}
}

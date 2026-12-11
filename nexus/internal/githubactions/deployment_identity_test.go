package githubactions

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

type workflowKeyFixture func(*http.Request) (*http.Response, error)

func (f workflowKeyFixture) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestDeploymentWorkflowIdentity(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	scope := WorkflowScope{Repository: "fixture/project", RepositoryID: "123", Workflow: ".github/workflows/build.yml", Branch: "main"}
	const audience = "nexus:deploy:one:sha256:example"
	now := time.Now().Unix()
	valid := map[string]any{
		"iss": workflowIssuer, "aud": audience, "iat": now, "nbf": now, "exp": now + 300,
		"repository": scope.Repository, "repository_id": scope.RepositoryID, "event_name": "push",
		"ref": "refs/heads/main", "workflow_ref": "fixture/project/.github/workflows/build.yml@refs/heads/main",
		"sha": strings.Repeat("a", 40), "run_id": "100", "run_attempt": "1",
	}
	encode := base64.RawURLEncoding.EncodeToString
	signed := func(values map[string]any, header string) string {
		t.Helper()
		payload, err := json.Marshal(values)
		if err != nil {
			t.Fatal(err)
		}
		input := encode([]byte(header)) + "." + encode(payload)
		hash := sha256.Sum256([]byte(input))
		signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, hash[:])
		if err != nil {
			t.Fatal(err)
		}
		return input + "." + encode(signature)
	}
	fetches := 0
	client := &http.Client{Transport: workflowKeyFixture(func(r *http.Request) (*http.Response, error) {
		fetches++
		if r.Method != "GET" || r.URL.String() != workflowIssuer+"/.well-known/jwks" {
			t.Fatal("unexpected signing key request", r.URL)
		}
		body := fmt.Sprintf(`{"keys":[{"kid":"test-key","kty":"RSA","use":"sig","alg":"RS256","n":%q,"e":"AQAB"}]}`, encode(key.N.Bytes()))
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	cache := &workflowKeys{client: client}
	verifier := &WorkflowVerifier{findKey: cache.find}
	const header = `{"alg":"RS256","kid":"test-key"}`
	token := signed(valid, header)
	build, err := verifier.Verify(t.Context(), token, audience, scope)
	if err != nil || build.RunID != "100" || build.RunAttempt != "1" || build.Repository != scope.Repository || build.Commit != valid["sha"] {
		t.Fatal(build, err)
	}
	for name, edits := range map[string]map[string]any{
		"another app":      {"aud": "nexus:deploy:two:sha256:example"},
		"different digest": {"aud": "nexus:deploy:one:sha256:other"},
		"another repo":     {"repository_id": "456"},
		"another workflow": {"workflow_ref": "fixture/project/.github/workflows/other.yml@refs/heads/main"},
		"reusable job":     {"job_workflow_ref": "other/repo/.github/workflows/job.yml@refs/heads/main"},
		"other branch":     {"ref": "refs/heads/dev"},
		"untrusted event":  {"event_name": "pull_request_target"},
		"expired":          {"iat": now - 301, "nbf": now - 301, "exp": now - 1},
		"wrong issuer":     {"iss": "https://example.com"},
	} {
		t.Run(name, func(t *testing.T) {
			claims := make(map[string]any, len(valid))
			for k, v := range valid {
				claims[k] = v
			}
			for k, v := range edits {
				claims[k] = v
			}
			if _, err := verifier.Verify(t.Context(), signed(claims, header), audience, scope); !errors.Is(err, ErrDenied) {
				t.Fatal(err)
			}
		})
	}
	unsigned, sig, _ := strings.Cut(token, ".")
	payload, signature, _ := strings.Cut(sig, ".")
	badSignature, _ := base64.RawURLEncoding.DecodeString(signature)
	badSignature[0] ^= 0x80
	for _, invalid := range []string{
		unsigned + "." + payload + "." + encode(badSignature),
		signed(valid, `{"alg":"HS256","kid":"test-key"}`),
		signed(valid, `{"alg":"RS256","kid":"unknown","jku":"https://example.com/keys"}`),
	} {
		if _, err := verifier.Verify(t.Context(), invalid, audience, scope); !errors.Is(err, ErrDenied) {
			t.Fatal(err)
		}
	}
	if fetches != 1 {
		t.Fatal("key cache did not bound upstream fetches", fetches)
	}
}

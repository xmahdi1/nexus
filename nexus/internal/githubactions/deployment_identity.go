package githubactions

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const workflowIssuer = "https://token.actions.githubusercontent.com"

var (
	workflowFile   = regexp.MustCompile(`^\.github/workflows/[a-zA-Z0-9_-][a-zA-Z0-9_.-]{0,100}\.ya?ml$`)
	workflowBranch = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._/-]{0,127}$`)
	workflowCommit = regexp.MustCompile(`^[a-f0-9]{40}$`)
	workflowKeyID  = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,128}$`)
)

type WorkflowScope struct {
	Repository   string `json:"repository"`
	RepositoryID string `json:"repositoryId"`
	Workflow     string `json:"workflow"`
	Branch       string `json:"branch"`
}

func (s WorkflowScope) Valid() bool {
	owner, name, _ := strings.Cut(s.Repository, "/")
	id, err := strconv.ParseInt(s.RepositoryID, 10, 64)
	return err == nil && strconv.FormatInt(id, 10) == s.RepositoryID &&
		(Repository{Owner: owner, Name: name, ID: id}).Validate() == nil &&
		workflowFile.MatchString(s.Workflow) && workflowBranch.MatchString(s.Branch) &&
		!strings.Contains(s.Branch, "..") && !strings.Contains(s.Branch, "//") && !strings.HasSuffix(s.Branch, "/")
}

type WorkflowBuild struct {
	Repository string `json:"repository"`
	RunID      string `json:"runId"`
	RunAttempt string `json:"runAttempt"`
	Commit     string `json:"commit"`
}

type workflowClaims struct {
	Issuer       string          `json:"iss"`
	Audience     json.RawMessage `json:"aud"`
	IssuedAt     int64           `json:"iat"`
	NotBefore    int64           `json:"nbf"`
	ExpiresAt    int64           `json:"exp"`
	Event        string          `json:"event_name"`
	Ref          string          `json:"ref"`
	WorkflowRef  string          `json:"workflow_ref"`
	JobRef       string          `json:"job_workflow_ref"`
	RepositoryID string          `json:"repository_id"`
	Repository   string          `json:"repository"`
	RunID        string          `json:"run_id"`
	RunAttempt   string          `json:"run_attempt"`
	Commit       string          `json:"sha"`
}

type WorkflowVerifier struct {
	findKey func(context.Context, string) (*rsa.PublicKey, error)
}

func NewWorkflowVerifier() *WorkflowVerifier {
	client := &http.Client{
		Timeout:       5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	keys := &workflowKeys{client: client}
	return &WorkflowVerifier{findKey: keys.find}
}

// Verify authenticates the workflow and its signed audience. The workflow
// chooses the digest it reports, which is not an independent image attestation.
func (v *WorkflowVerifier) Verify(ctx context.Context, token, audience string, scope WorkflowScope) (WorkflowBuild, error) {
	header, rest, ok := strings.Cut(token, ".")
	payload, signature, signed := strings.Cut(rest, ".")
	if !ok || !signed || len(token) > 8192 || len(header) > 512 || len(signature) > 700 {
		return WorkflowBuild{}, ErrDenied
	}
	var metadata struct {
		Algorithm string `json:"alg"`
		KeyID     string `json:"kid"`
	}
	if !decodeWorkflowPart(header, &metadata) || metadata.Algorithm != "RS256" || !workflowKeyID.MatchString(metadata.KeyID) {
		return WorkflowBuild{}, ErrDenied
	}
	var claims workflowClaims
	// Unverified claims may reject an obviously invalid token. Never return an
	// identity until the signature has been checked against GitHub's fixed keys.
	if !decodeWorkflowPart(payload, &claims) || !claims.matches(scope, audience, time.Now()) {
		return WorkflowBuild{}, ErrDenied
	}
	sig, err := base64.RawURLEncoding.Strict().DecodeString(signature)
	if err != nil {
		return WorkflowBuild{}, ErrDenied
	}
	key, err := v.findKey(ctx, metadata.KeyID)
	if err != nil {
		return WorkflowBuild{}, err
	}
	digest := sha256.Sum256([]byte(header + "." + payload))
	if rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], sig) != nil || claims.ExpiresAt <= time.Now().Unix() {
		return WorkflowBuild{}, ErrDenied
	}
	return WorkflowBuild{Repository: scope.Repository, RunID: claims.RunID, RunAttempt: claims.RunAttempt, Commit: claims.Commit}, nil
}

func decodeWorkflowPart(encoded string, value any) bool {
	raw, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	return err == nil && json.Unmarshal(raw, value) == nil
}

func (c workflowClaims) matches(scope WorkflowScope, audience string, now time.Time) bool {
	ref := "refs/heads/" + scope.Branch
	workflow := scope.Repository + "/" + scope.Workflow + "@" + ref
	current := now.Unix()
	if c.Issuer != workflowIssuer || c.IssuedAt <= current-600 || c.IssuedAt > current+30 ||
		c.NotBefore <= 0 || c.NotBefore > current+30 || c.ExpiresAt <= current || c.ExpiresAt > c.IssuedAt+600 ||
		c.IssuedAt >= c.ExpiresAt || c.NotBefore >= c.ExpiresAt ||
		c.RepositoryID != scope.RepositoryID || !strings.EqualFold(c.Repository, scope.Repository) ||
		c.Ref != ref || c.WorkflowRef != workflow || (c.JobRef != "" && c.JobRef != workflow) ||
		(c.Event != "push" && c.Event != "workflow_dispatch") || !workflowCommit.MatchString(c.Commit) ||
		!workflowRunNumber(c.RunID) || !workflowRunNumber(c.RunAttempt) {
		return false
	}
	var single string
	if json.Unmarshal(c.Audience, &single) == nil {
		return single == audience
	}
	var list []string
	return json.Unmarshal(c.Audience, &list) == nil && len(list) == 1 && list[0] == audience
}

func workflowRunNumber(value string) bool {
	number, err := strconv.ParseInt(value, 10, 64)
	return err == nil && validID(number) && strconv.FormatInt(number, 10) == value
}

type workflowKeys struct {
	client      *http.Client
	mu          sync.Mutex
	keys        map[string]*rsa.PublicKey
	until       time.Time
	nextRefresh time.Time
}

func (k *workflowKeys) find(ctx context.Context, id string) (*rsa.PublicKey, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	now := time.Now()
	if key := k.keys[id]; key != nil && now.Before(k.until) {
		return key, nil
	}
	if now.Before(k.nextRefresh) {
		if now.Before(k.until) {
			return nil, ErrDenied
		}
		return nil, ErrUnavailable
	}
	k.nextRefresh = now.Add(time.Minute)
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, workflowIssuer+"/.well-known/jwks", nil)
	if err != nil {
		return nil, ErrUnavailable
	}
	response, err := k.client.Do(request)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, ErrUnavailable
	}
	const limit = 64 << 10
	raw, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	var document struct {
		Keys []struct {
			ID       string `json:"kid"`
			Type     string `json:"kty"`
			Use      string `json:"use"`
			Alg      string `json:"alg"`
			Modulus  string `json:"n"`
			Exponent string `json:"e"`
		} `json:"keys"`
	}
	if err != nil || len(raw) > limit || json.Unmarshal(raw, &document) != nil || len(document.Keys) > 32 {
		return nil, ErrUnavailable
	}
	keys := make(map[string]*rsa.PublicKey, len(document.Keys))
	for _, item := range document.Keys {
		if item.Type != "RSA" || (item.Use != "" && item.Use != "sig") || (item.Alg != "" && item.Alg != "RS256") || !workflowKeyID.MatchString(item.ID) {
			continue
		}
		n, nErr := base64.RawURLEncoding.Strict().DecodeString(item.Modulus)
		if nErr != nil || len(n) < 256 || len(n) > 512 || item.Exponent != "AQAB" || keys[item.ID] != nil {
			return nil, ErrUnavailable
		}
		key := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: 65537}
		if key.N.BitLen() < 2048 || key.N.Bit(0) == 0 {
			return nil, ErrUnavailable
		}
		keys[item.ID] = key
	}
	if len(keys) == 0 {
		return nil, ErrUnavailable
	}
	k.keys, k.until = keys, now.Add(10*time.Minute)
	if keys[id] == nil {
		return nil, ErrDenied
	}
	return keys[id], nil
}

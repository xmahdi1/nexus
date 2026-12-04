package vault

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"strings"
)

const controllerAuth = "nexus-controller"
const controllerPolicyName = "nexus-controller"
const snapshotPolicyName = "nexus-snapshot"
const restorePolicyName = "nexus-snapshot-restore"
const ManagedSecretMount = "nexus"

const revokeSelfPolicy = `path "auth/token/revoke-self" {
  capabilities = ["update"]
}
`

const snapshotPolicy = revokeSelfPolicy + `path "sys/storage/raft/snapshot" {
  capabilities = ["read", "sudo"]
}
`

const restorePolicy = revokeSelfPolicy + `path "sys/storage/raft/snapshot" {
  capabilities = ["update", "sudo"]
}
`

const controllerPolicy = revokeSelfPolicy + `path "auth/token/lookup-self" {
  capabilities = ["read"]
}
path "sys/mounts" {
  capabilities = ["read"]
}
path "nexus/data/*" {
  capabilities = ["read", "create", "update"]
}
path "nexus/metadata/*" {
  capabilities = ["read", "list"]
}
path "nexus/metadata" {
  capabilities = ["read", "list"]
}
`

func validBootstrapToken(token string) bool {
	return token != "" && len(token) <= 8192 && !strings.ContainsAny(token, "\r\n\x00")
}

// ConfigureManagedController provisions the KV mount and separate certificate
// roles for secret operations and snapshots using the initial token.
func ConfigureManagedController(ctx context.Context, c *http.Client, p Profile, identity tls.Certificate, root string) error {
	if c == nil || p.Validate() != nil || p.Namespace != "" || !validBootstrapToken(root) || len(identity.Certificate) != 1 {
		return ErrInvalidAdmin
	}
	leaf, err := x509.ParseCertificate(identity.Certificate[0])
	if err != nil || leaf.IsCA || leaf.Subject.CommonName == "" {
		return ErrInvalidAdmin
	}
	isClient := false
	for _, use := range leaf.ExtKeyUsage {
		isClient = isClient || use == x509.ExtKeyUsageClientAuth
	}
	if !isClient {
		return ErrInvalidAdmin
	}
	client := *c
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	current := func() bool { return ctx.Err() == nil }
	ensure := func(mount, kind, path string, auth bool, body map[string]any) error {
		inspect := func() error { return verifyAdminMount(ctx, &client, p, root, mount, kind, auth) }
		err := inspect()
		if !errors.Is(err, ErrNotFound) {
			return err
		}
		_, err = adminRPC(ctx, &client, p, root, http.MethodPost, path, body, true, current)
		if err != nil {
			return err
		}
		return inspect()
	}
	if err := ensure(ManagedSecretMount, "kv", "/v1/sys/mounts/"+ManagedSecretMount, false,
		map[string]any{"type": "kv", "options": map[string]string{"version": "2"}}); err != nil {
		return err
	}
	if err := ensure(controllerAuth, "cert", "/v1/sys/auth/"+controllerAuth, true, map[string]any{"type": "cert"}); err != nil {
		return err
	}
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: identity.Certificate[0]})
	for _, role := range []struct{ name, policyName, policy string }{
		{"controller", controllerPolicyName, controllerPolicy},
		{"snapshot", snapshotPolicyName, snapshotPolicy},
		{"snapshot-restore", restorePolicyName, restorePolicy},
	} {
		if _, err := adminRPC(ctx, &client, p, root, http.MethodPut, "/v1/sys/policies/acl/"+role.policyName,
			map[string]any{"policy": role.policy}, true, current); err != nil {
			return err
		}
		if _, err := adminRPC(ctx, &client, p, root, http.MethodPost, "/v1/auth/"+controllerAuth+"/certs/"+role.name,
			map[string]any{
				"certificate": string(cert), "allowed_common_names": []string{leaf.Subject.CommonName},
				"token_policies": []string{role.policyName}, "token_no_default_policy": true,
				"token_ttl": 300, "token_max_ttl": 300,
			}, true, current); err != nil {
			return err
		}
	}
	token, err := ManagedControllerToken(ctx, &client, p)
	if err != nil {
		return err
	}
	if err = verifyAdminMount(ctx, &client, p, token, ManagedSecretMount, "kv", false); err != nil {
		return err
	}
	if err := RevokeVaultToken(ctx, &client, p, token); err != nil {
		return err
	}
	return VerifySnapshotCredentials(ctx, &client, p)
}

// ManagedControllerToken authenticates with the installed client certificate
// and admits only the short-lived controller policy.
func ManagedControllerToken(ctx context.Context, c *http.Client, p Profile) (string, error) {
	return managedCertificateToken(ctx, c, p, "controller", controllerPolicyName)
}

func managedCertificateToken(ctx context.Context, c *http.Client, p Profile, role, policy string) (string, error) {
	if c == nil || p.Validate() != nil || p.Namespace != "" {
		return "", ErrInvalidAdmin
	}
	client := *c
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	raw, err := adminRPC(ctx, &client, p, "", http.MethodPost, "/v1/auth/"+controllerAuth+"/login",
		map[string]any{"name": role}, true, func() bool { return ctx.Err() == nil })
	if err != nil {
		return "", err
	}
	defer clear(raw["auth"])
	var auth struct {
		ClientToken   string   `json:"client_token"`
		Policies      []string `json:"token_policies"`
		LeaseDuration int      `json:"lease_duration"`
	}
	if json.Unmarshal(raw["auth"], &auth) != nil || !validBootstrapToken(auth.ClientToken) ||
		auth.LeaseDuration <= 0 || auth.LeaseDuration > 300 || len(auth.Policies) != 1 || auth.Policies[0] != policy {
		return "", ErrDenied
	}
	return auth.ClientToken, nil
}

func RevokeVaultToken(ctx context.Context, c *http.Client, p Profile, token string) error {
	if c == nil || p.Validate() != nil || p.Namespace != "" || !validBootstrapToken(token) {
		return ErrInvalidAdmin
	}
	client := *c
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	_, err := adminRPC(ctx, &client, p, token, http.MethodPost, "/v1/auth/token/revoke-self", nil,
		true, func() bool { return ctx.Err() == nil })
	return err
}

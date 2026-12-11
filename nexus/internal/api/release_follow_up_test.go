package api

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/xmahdi1/nexus/internal/authorization"
	nexuscrypto "github.com/xmahdi1/nexus/internal/crypto"
	"github.com/xmahdi1/nexus/internal/models"
	"github.com/xmahdi1/nexus/internal/operations"
	"github.com/xmahdi1/nexus/internal/remoteaction"
)

func TestReleaseFollowUpProposesPromotionAndRollback(t *testing.T) {
	database, router, owner, actor := rbacFixture(t, "admin", "global", "")
	now := time.Now().UTC()
	for _, host := range []string{"dev", "prod"} {
		if err := database.Create(&authorization.Grant{
			ID: "release-" + host, PrincipalID: actor, PrincipalKind: "user", RoleID: "host-control",
			ScopeType: "server", ScopeID: host, CreatedAt: now,
		}).Error; err != nil {
			t.Fatal(err)
		}
		if err := database.Create(&models.DeployedApp{
			ID: host + "-app", ServerID: host, Name: host, ComposePath: "/opt/nexus-apps/" + host,
		}).Error; err != nil {
			t.Fatal(err)
		}
	}
	request := func(method, path, body string, status int) string {
		t.Helper()
		response := policyRequest(router, owner, method, path, body)
		if response.Code != status {
			t.Fatalf("%s %s: got %d, want %d: %s", method, path, response.Code, status, response.Body)
		}
		return response.Body.String()
	}
	const dev = "/api/servers/dev/apps/dev-app/delivery"
	const prod = "/api/servers/prod/apps/prod-app/delivery"
	const original = "00000000-0000-4000-8000-000000000001"
	revision := "sha256:" + strings.Repeat("a", 64)
	image := "ghcr.io/fixture/web@sha256:" + strings.Repeat("b", 64)
	previous := "ghcr.io/fixture/web@sha256:" + strings.Repeat("c", 64)
	request("PUT", dev, fmt.Sprintf(`{"revision":0,"service":"web","repository":"ghcr.io/fixture/web","composeRevision":%q,"environment":"Staging"}`, revision), 200)
	gated := fmt.Sprintf(`{"revision":0,"service":"web","repository":"ghcr.io/fixture/web","composeRevision":%q,"environment":"Production","requireHealth":true,"requireSecondReviewer":true}`, revision)
	request("PUT", prod, strings.Replace(gated, `"requireHealth":true`, `"requireAttestation":true`, 1), 400)
	request("PUT", prod, gated, 200)
	request("POST", dev+"/proposals", fmt.Sprintf(`{"requestId":%q,"image":%q,"policyRevision":1}`, original, image), 200)
	request("POST", dev+"/proposals/"+original+"/approve", "", 200)
	follow := dev + "/proposals/" + original
	const promotion = `{"requestId":"00000000-0000-4000-8000-000000000002","targetServer":"prod","targetApp":"prod-app","policyRevision":1}`
	request("POST", follow+"/promote", promotion, 404)
	id := operations.ReleaseRunID(original)
	output, err := nexuscrypto.EncryptJobOutput(bytes.Repeat([]byte{9}, 32), id, "dev", []byte("Rollback candidate "+previous+"\n"))
	if err != nil {
		t.Fatal(err)
	}
	exit := 0
	if err := database.Create(&models.SupervisedRun{
		ID: id, Kind: "operation", Action: remoteaction.ApprovedRelease, ActorID: actor, ServerID: "dev",
		OperationContext: original, CreatedAt: now, FinishedAt: &now, VerifiedAt: &now, ExitCode: &exit,
		State: "exited", OutputEnc: output, CommandHash: strings.Repeat("d", 64),
	}).Error; err != nil {
		t.Fatal(err)
	}
	request("POST", follow+"/promote", strings.Replace(promotion, "prod-app", "dev-app", 1), 400)
	result := request("POST", follow+"/promote", promotion, 200)
	for _, want := range []string{image, `"state":"pending"`, `"environment":"Production"`, `"sourceKind":"promotion"`, `"requireHealth":true`, `"requireSecondReviewer":true`} {
		if !strings.Contains(result, want) {
			t.Fatalf("missing %s in %s", want, result)
		}
	}
	if strings.Contains(result, original) {
		t.Fatal("foreign app proposal ID exposed", result)
	}
	request("POST", follow+"/promote", promotion, 200)
	request("POST", prod+"/proposals/00000000-0000-4000-8000-000000000002/approve", "", 409)
	const rollback = `{"requestId":"00000000-0000-4000-8000-000000000003","policyRevision":1}`
	result = request("POST", follow+"/rollback", rollback, 200)
	if !strings.Contains(result, previous) || !strings.Contains(result, `"state":"pending"`) || !strings.Contains(result, `"sourceKind":"rollback"`) {
		t.Fatal("rollback did not require a separate approval", result)
	}
	const next = "00000000-0000-4000-8000-000000000005"
	request("POST", dev+"/proposals", fmt.Sprintf(`{"requestId":%q,"image":%q,"policyRevision":1}`, next, image), 200)
	if err := database.Create(&models.SupervisedRun{
		ID: operations.ReleaseRunID(next), Kind: "operation", Action: remoteaction.ApprovedRelease,
		ActorID: actor, ServerID: "dev", OperationContext: next, CreatedAt: now.Add(time.Second),
		State: "unknown", CommandHash: strings.Repeat("d", 64),
	}).Error; err != nil {
		t.Fatal(err)
	}
	request("POST", follow+"/rollback", strings.Replace(rollback, "0003", "0006", 1), 409)

	if err := database.Where("id='release-prod'").Delete(&authorization.Grant{}).Error; err != nil {
		t.Fatal(err)
	}
	request("POST", follow+"/promote", strings.Replace(promotion, "0002", "0004", 1), 403)
}

package jobsupervisor

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xmahdi1/nexus/internal/db"
	"github.com/xmahdi1/nexus/internal/models"
)

func TestManagedAnsibleReusesReservationAndEncryptedReceiptsAfterLostAcknowledgement(t *testing.T) {
	key := bytes.Repeat([]byte{8}, 32)
	database, err := db.Init(filepath.Join(t.TempDir(), "managed.db"), key)
	if err != nil {
		t.Fatal(err)
	}
	connection, _ := database.DB()
	defer connection.Close()
	input := []byte("private approved input")
	run := models.SupervisedRun{ID: strings.Repeat("a", 32), Kind: "ansible", ActorID: "actor", CommandHash: DigestWithInput("fixed managed worker", input), State: "prepared", CreatedAt: time.Now().UTC()}
	if err := database.Create(&run).Error; err != nil {
		t.Fatal(err)
	}
	starts, inspections, cancellations := 0, 0, 0
	invocation := strings.Repeat("b", 32)
	service := NewManagedAnsibleService(database, key, func(ctx context.Context, request Request) (Snapshot, error) {
		if request.ID != run.ID || request.Hash != run.CommandHash {
			t.Fatal("reservation identity changed")
		}
		var stored models.SupervisedRun
		if err := database.First(&stored, "id=?", run.ID).Error; err != nil || stored.DispatchStartedAt == nil {
			t.Fatal("execution reached the transport before its durable claim", err)
		}
		switch request.Action {
		case "start":
			starts++
			if request.Isolation != "ansible" || request.RuntimeSeconds != 30 || !bytes.Equal(request.Input, input) || request.BeforeDispatch == nil || !request.BeforeDispatch() {
				t.Fatal("approved input or dispatch guard was lost")
			}
			return Snapshot{State: "unknown"}, errors.New("lost acknowledgement after effect")
		case "inspect":
			inspections++
			if len(request.Input) != 0 || request.Command != "" {
				t.Fatal("inspection sent execution input again")
			}
			return Snapshot{State: "running", Verified: true, InvocationID: invocation}, nil
		case "cancel":
			cancellations++
			if stored.CancelRequestedAt == nil || request.InvocationID != invocation {
				t.Fatal("cancellation was not persisted or lost its invocation")
			}
			code := 143
			return Snapshot{State: "cancelled", Verified: true, Empty: true, ExitCode: &code, InvocationID: invocation, Output: "private numeric receipt"}, nil
		}
		t.Fatal("unexpected managed action", request.Action)
		return Snapshot{}, nil
	})
	service.Guard = func() bool { return true }
	result, err := service.DispatchAnsible(context.Background(), run, "fixed managed worker", input, 30)
	if err == nil || result.NoDispatch || result.Terminal() || starts != 1 {
		t.Fatal("lost acknowledgement invented no-submission or termination proof", result, err)
	}
	result, err = service.DispatchAnsible(context.Background(), run, "fixed managed worker", input, 30)
	if err != nil || result.State != "running" || starts != 1 || inspections != 1 {
		t.Fatal("duplicate admission replayed the start", result, err)
	}
	if err := database.First(&run, "id=?", run.ID).Error; err != nil || run.FinishedAt != nil || run.InvocationID != invocation {
		t.Fatal("unconfirmed execution history was lost", err)
	}
	result, err = service.Inspect(context.Background(), run, "cancel")
	if err != nil || !result.Terminal() || cancellations != 1 {
		t.Fatal("managed cancellation did not retain terminal proof", result, err)
	}
	if err := database.First(&run, "id=?", run.ID).Error; err != nil || run.OutputEnc == "" || strings.Contains(run.OutputEnc, "private numeric receipt") {
		t.Fatal("managed receipt was persisted in plaintext", err)
	}
	result, err = service.Inspect(context.Background(), run, "cancel")
	if err != nil || !result.Terminal() || cancellations != 1 || result.Output != "private numeric receipt" {
		t.Fatal("terminal cancellation was replayed or its protected receipt lost", result, err)
	}
}

func TestManagedAnsibleCannotExecuteAnotherProfileOrBypassRevocation(t *testing.T) {
	key := bytes.Repeat([]byte{8}, 32)
	database, err := db.Init(filepath.Join(t.TempDir(), "denied.db"), key)
	if err != nil {
		t.Fatal(err)
	}
	connection, _ := database.DB()
	defer connection.Close()
	calls := 0
	service := NewManagedAnsibleService(database, key, func(context.Context, Request) (Snapshot, error) {
		calls++
		return Snapshot{}, nil
	})
	for index, scenario := range []struct{ kind, host, task, profile string }{
		{"ansible", "", "", "revoked"},
		{"ansible", "remote", "", "ansible"},
		{"ansible", "", "task", "ansible"},
		{"operation", "", "", "ansible"},
		{"ansible", "", "", "backup"},
	} {
		run := models.SupervisedRun{ID: strings.Repeat(string(rune('a'+index)), 32), Kind: scenario.kind, ServerID: scenario.host, TaskID: scenario.task, ActorID: "actor", CommandHash: Digest("fixed"), State: "prepared", CreatedAt: time.Now().UTC()}
		if err := database.Create(&run).Error; err != nil {
			t.Fatal(err)
		}
		service.Guard = func() bool { return scenario.profile != "revoked" }
		var result Snapshot
		if scenario.profile == "backup" {
			result, _ = service.DispatchBackup(context.Background(), run, "fixed", nil, 30)
		} else {
			result, _ = service.DispatchAnsible(context.Background(), run, "fixed", nil, 30)
		}
		if !result.NoDispatch || result.State != "not_started" || calls != 0 {
			t.Fatal("managed admission boundary was bypassed", scenario, result)
		}
	}
}

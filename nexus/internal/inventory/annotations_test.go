package inventory

import (
	"context"
	"testing"
	"time"

	"github.com/xmahdi1/nexus/internal/authorization"
)

func TestAnnotationsSurviveCollectionRetirementAndReturn(t *testing.T) {
	s := fixture(t)
	obs := observation()
	s.Adapter = adapterFunc(func(context.Context, string) (Observation, error) { return obs, nil })
	collect := func() {
		t.Helper()
		if _, err := s.Discover(context.Background(), authorization.LegacyPrincipal, "dev"); err != nil {
			t.Fatal(err)
		}
	}
	collect()
	id := resourceID("dev", "container", obs.Containers[0].ID)
	var original Resource
	if err := s.DB.Take(&original, "id=?", id).Error; err != nil {
		t.Fatal(err)
	}
	label := ResourceLabel{ResourceID: id, Label: "Database", Revision: 2, UpdatedBy: authorization.LegacyPrincipal, UpdatedAt: time.Now()}
	if err := s.DB.Create(&label).Error; err != nil {
		t.Fatal(err)
	}
	if err := s.DB.Create(&ExplorerPin{ActorID: authorization.LegacyPrincipal, ResourceID: id, CreatedAt: time.Now()}).Error; err != nil {
		t.Fatal(err)
	}
	read := func(retired bool) {
		t.Helper()
		page, err := s.Explorer(context.Background(), authorization.LegacyPrincipal, ExplorerOptions{Limit: 100})
		if err != nil {
			t.Fatal(err)
		}
		for _, item := range page.Items {
			if item.ID != id {
				continue
			}
			if retired {
				if item.Annotations != nil {
					t.Fatal("retired annotations exposed")
				}
			} else if item.Annotations == nil || item.Annotations.Label != "Database" || !item.Annotations.Pinned || item.Annotations.Revision != 2 {
				t.Fatal("overlay lost", item)
			}
			if !item.FirstSeenAt.Equal(original.FirstSeenAt) || item.NaturalKey != original.NaturalKey {
				t.Fatal("identity changed")
			}
			return
		}
		t.Fatal("resource disappeared")
	}
	collect()
	read(false)
	containers := obs.Containers
	obs.Containers = nil
	collect()
	read(true)
	obs.Containers = containers
	obs.Containers[0].Name = "observed-new-name"
	collect()
	read(false)
}

package configpub

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"testing"

	"github.com/littlewolf9527/xsight/controller/internal/store"
)

type publishFailureStore struct {
	dao14d1WatchStore
	listErr error
	audit   publishFailureAudit
}

type publishFailureNodes struct {
	store.NodeRepo
	s *publishFailureStore
}

type publishFailureAudit struct {
	store.AuditLogRepo
	rows []store.AuditLog
}

func (s *publishFailureStore) Nodes() store.NodeRepo {
	return publishFailureNodes{NodeRepo: s.dao14d1WatchStore.Nodes(), s: s}
}

func (r publishFailureNodes) List(ctx context.Context) ([]store.Node, error) {
	if r.s.nodeLists == 0 && r.s.listErr != nil {
		r.s.nodeLists++
		return nil, r.s.listErr
	}
	return r.NodeRepo.List(ctx)
}

func (s *publishFailureStore) AuditLog() store.AuditLogRepo { return &s.audit }

func (r *publishFailureAudit) Create(_ context.Context, entry *store.AuditLog) error {
	r.rows = append(r.rows, *entry)
	return nil
}

func TestPublishAuditOnFailure(t *testing.T) {
	readErr := errors.New("injected read failure")
	for _, tc := range []struct {
		name                  string
		thresholdErr, listErr error
		wantErr               string
		wantLists             int
	}{
		{"BuildWatchConfig", readErr, nil, "build watch config: load thresholds: injected read failure", 0},
		{"ListNodes", nil, readErr, "list nodes: injected read failure", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &publishFailureStore{listErr: tc.listErr}
			s.thresholdError = tc.thresholdErr
			pub := New(s, s, func() []string { return []string{"n1"} })
			userID := 42
			const diff = `{"before":{"value":5000},"after":{"value":9000}}`
			version, err := pub.Publish(t.Context(), &userID, "threshold", "17", "update", json.RawMessage(diff))
			if version != 0 || !errors.Is(err, readErr) || err.Error() != tc.wantErr {
				t.Errorf("version=%d err=%v, want zero and %q wrapping the read error", version, err, tc.wantErr)
			}
			if s.nodeLists != tc.wantLists || s.versions != 0 || s.pushes != 0 {
				t.Errorf("node lists=%d version writes=%d pushes=%d, want %d, 0, 0", s.nodeLists, s.versions, s.pushes, tc.wantLists)
			}
			want := []store.AuditLog{{
				UserID: new(42), EntityType: "threshold", EntityID: "17", Action: "update",
				Diff: json.RawMessage(diff), DeliveryVersion: nil,
			}}
			if !reflect.DeepEqual(s.audit.rows, want) {
				t.Errorf("audits=%+v, want %+v", s.audit.rows, want)
			}
			t.Logf("error=%v audits=%d version writes=%d pushes=%d", err, len(s.audit.rows), s.versions, s.pushes)
		})
	}
}

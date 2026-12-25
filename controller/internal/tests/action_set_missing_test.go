package tests

import (
	"context"
	"errors"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/littlewolf9527/xsight/controller/internal/api"
	"github.com/littlewolf9527/xsight/controller/internal/configpub"
	"github.com/littlewolf9527/xsight/controller/internal/store"
)

type missingActionStore struct {
	*dao14d1Store
	missing   int
	updateErr error
}

type missingActionRows struct {
	store.ResponseRepo
	s *missingActionStore
}

func (s *missingActionStore) Responses() store.ResponseRepo {
	return missingActionRows{s.dao14d1Store.Responses(), s}
}

func (r missingActionRows) UpdateActionSet(ctx context.Context, parent, child *store.ResponseAction, ids []int) error {
	// Delete only after the handler has read both actions.
	if err := r.DeleteAction(ctx, r.s.missing); err != nil {
		return err
	}
	r.s.updateErr = r.ResponseRepo.UpdateActionSet(ctx, parent, child, ids)
	return r.s.updateErr
}

func TestActionSetUpdateMissing(t *testing.T) {
	for _, tc := range []struct {
		name, step string
		id, status int
		message    string
	}{
		{"Parent", store.ActionParentRow, 10, http.StatusNotFound, "action not found"},
		{"Child", store.ActionChildRow, 20, http.StatusInternalServerError, "failed to sync paired action: database error"},
	} {
		checkError := func(t *testing.T, err error) {
			t.Helper()
			failure, ok := errors.AsType[*store.ActionSetError](err)
			if !ok || failure.Step != tc.step || !errors.Is(failure.Err, pgx.ErrNoRows) {
				t.Errorf("error=%v, want %s wrapping pgx.ErrNoRows", err, tc.step)
			}
			if tc.id == 20 && (err == nil || !strings.Contains(err.Error(), "paired action 20:")) {
				t.Errorf("missing child ID in error: %v", err)
			}
		}
		t.Run("Memory"+tc.name, func(t *testing.T) {
			s := dao12aFixture(t, "xdrop", true)
			parent, child := dao12aState(s, 10), dao12aState(s, 20)
			if err := s.responses.DeleteAction(t.Context(), tc.id); err != nil {
				t.Fatal(err)
			}
			rows, targets := dao12aCopy(s.responses.actions), dao12aCopy(s.xdropTargets.targets)
			if len(rows) != 1 || rows[0].ID == tc.id || len(targets) != 1 {
				t.Fatal("expected one action and its targets before update")
			}
			parent.Priority, child.Priority = 7, 7
			checkError(t, s.responses.UpdateActionSet(t.Context(), parent, child, []int{3, 4}))
			if !reflect.DeepEqual(s.responses.actions, rows) || !reflect.DeepEqual(s.xdropTargets.targets, targets) {
				t.Errorf("rollback changed remaining rows or targets: %+v %v", s.responses.actions, s.xdropTargets.targets)
			}
			t.Logf("step=%s, surviving actions=%d targets=%v", tc.step, len(rows), targets)
		})
		t.Run("Handler"+tc.name, func(t *testing.T) {
			s := &missingActionStore{dao14d1Store: dao14d1Fixture(), missing: tc.id}
			for _, row := range dao12aFixture(t, "xdrop", true).responses.actions {
				s.actions[row.ID], s.targets[row.ID] = row, []int{1, 2}
			}
			pub := configpub.New(s, s, func() []string { return []string{"n1"} })
			router := api.NewRouter(api.Dependencies{Store: s, JWTSecret: testJWTSecret, ConfigPub: pub})
			w := putActionRaw(t, router, 10, map[string]any{"priority": 7, "target_node_ids": []int{3, 4}})
			checkError(t, s.updateErr)
			if w.Code != tc.status {
				t.Errorf("status=%d want=%d body=%s", w.Code, tc.status, w.Body)
			}
			adJSON(t, "response", w.Body.Bytes(), map[string]string{"error": tc.message})
			if s.audits != 0 || s.pushes != 0 || s.versions != 0 {
				t.Errorf("audits=%d pushes=%d version writes=%d, want zero", s.audits, s.pushes, s.versions)
			}
			t.Logf("status=%d body=%s audits=%d pushes=%d version writes=%d", w.Code, w.Body, s.audits, s.pushes, s.versions)
		})
	}
}

func TestResponseTargetsReadError(t *testing.T) {
	s := adFixture()
	adSeedTargets(t, s, adSeedAction(t, s, "xdrop", true))
	s.targetsUnknown = true
	w := adRequest(t, s, http.MethodGet, "/api/responses/1", "", http.StatusInternalServerError)
	adJSON(t, "response", w.Body.Bytes(), map[string]string{"error": "database error"})
	t.Logf("status=%d body=%s", w.Code, w.Body)
}

func TestActionSetPairedErrorID(t *testing.T) {
	for _, tc := range []struct{ name, step, want string }{
		{"CreateChild", store.ActionChildRow, "parent action 30:"},
		{"CreateTargets", store.ActionChildTargets, "paired action 31:"},
		{"UpdateChild", store.ActionChildRow, "paired action 20:"},
		{"UpdateTargets", store.ActionChildTargets, "paired action 20:"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := dao12aFixture(t, "xdrop", true)
			s := &actionSetProbe{MockStore: fixture.MockStore, fail: tc.step}
			parent, child := dao12aState(fixture, 10), dao12aState(fixture, 20)
			var err error
			if strings.HasPrefix(tc.name, "Create") {
				parent.ID, child.ID = 0, 0
				_, err = s.Responses().CreateActionSet(t.Context(), parent, child, []int{1})
			} else {
				err = s.Responses().UpdateActionSet(t.Context(), parent, child, []int{1})
			}
			failure, ok := errors.AsType[*store.ActionSetError](err)
			pg, pgOK := errors.AsType[*pgconn.PgError](err)
			if !ok || failure.Step != tc.step || !pgOK || pg.Code != "23503" || !strings.Contains(failure.Err.Error(), tc.want) {
				t.Fatalf("error=%v, want step=%s ID context=%q and SQLSTATE 23503", err, tc.step, tc.want)
			}
		})
	}
}

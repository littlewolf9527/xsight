package postgres

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/littlewolf9527/xsight/controller/internal/store"
)

func TestActionSetDeleteUpdateLock(t *testing.T) {
	db, parent, child, a, _ := actionSetPG(t)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	if _, err := db.Responses().CreateActionSet(ctx, &parent, &child, []int{a}); err != nil {
		t.Fatal(err)
	}
	checkActionPair(t, db, parent, child, a)
	blocker, err := db.Pool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer blocker.Rollback(context.Background())
	var id int
	if err := blocker.QueryRow(ctx, `SELECT id FROM response_actions WHERE id=$1 FOR UPDATE`, parent.ID).Scan(&id); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		done <- db.Responses().DeleteActionSet(ctx, parent.ID, parent.PairedWith)
	}()
	waitActionLocks(t, ctx, blocker, 1)
	// Both writers hold their connections. The probe releases its lock at statement end.
	err = db.Pool().QueryRow(ctx, `SELECT id FROM response_actions WHERE id=$1 FOR UPDATE NOWAIT`, *parent.PairedWith).Scan(&id)
	if err != nil || id != *parent.PairedWith {
		t.Errorf("child %d must still be present and lockable while delete waits: id=%d err=%v", *parent.PairedWith, id, err)
	}
	if err := blocker.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	rows, err := db.Responses().ListActions(ctx, parent.ResponseID)
	if err != nil || len(rows) != 0 {
		t.Fatalf("actions after delete=%d err=%v", len(rows), err)
	}
	if err := db.Responses().DeleteActionSet(ctx, parent.ID, parent.PairedWith); err != nil {
		t.Fatalf("repeat delete: %v", err)
	}
	t.Log("blocked deletes=1, child locked with NOWAIT, remaining actions=0")
}

func TestActionSetUpdateMissing(t *testing.T) {
	t.Run("ZeroRows", func(t *testing.T) {
		exec := func(context.Context, string, ...any) (pgconn.CommandTag, error) {
			return pgconn.NewCommandTag("UPDATE 0"), nil
		}
		row := &store.ResponseAction{ID: 10}
		if err := updateAction(t.Context(), exec, row, true); !errors.Is(err, pgx.ErrNoRows) {
			t.Errorf("set update returned %v, want pgx.ErrNoRows", err)
		}
		if err := updateAction(t.Context(), exec, row, false); err != nil {
			t.Errorf("standalone update returned %v, want nil", err)
		}
	})
	for _, name := range []string{"Parent", "Child", "ChildStaleLink"} {
		t.Run(name, func(t *testing.T) {
			db, parent, child, a, _ := actionSetPG(t)
			ctx := t.Context()
			repo := db.Responses()
			if _, err := repo.CreateActionSet(ctx, &parent, &child, []int{a}); err != nil {
				t.Fatal(err)
			}
			checkActionPair(t, db, parent, child, a)
			child.ID = *parent.PairedWith
			missing, survivor, step := child, parent.ID, store.ActionChildRow
			if name == "Parent" {
				missing, survivor, step = parent, child.ID, store.ActionParentRow
			}
			if err := repo.DeleteAction(ctx, missing.ID); err != nil {
				t.Fatal(err)
			}
			before, err := repo.ListActions(ctx, parent.ResponseID)
			if err != nil || len(before) != 1 || before[0].ID != survivor || before[0].PairedWith != nil {
				t.Fatalf("unexpected state after deleting action %d: rows=%v err=%v", missing.ID, before, err)
			}
			if name == "Child" {
				// Use the cleared link so the child UPDATE itself must detect the missing row.
				parent = before[0]
			}
			parent.Priority, child.Priority = 7, 7
			err = repo.UpdateActionSet(ctx, &parent, &child, nil)
			failure, ok := errors.AsType[*store.ActionSetError](err)
			if !ok || failure.Step != step || !errors.Is(failure.Err, pgx.ErrNoRows) {
				t.Errorf("error=%v, want %s wrapping pgx.ErrNoRows", err, step)
			}
			if step == store.ActionChildRow && (err == nil || !strings.Contains(err.Error(), fmt.Sprintf("paired action %d:", child.ID))) {
				t.Errorf("missing child ID in error: %v", err)
			}
			if name == "ChildStaleLink" {
				checkActionFailure(t, err, store.ActionChildRow, "23503")
			}
			after, err := repo.ListActions(ctx, parent.ResponseID)
			if err != nil || !reflect.DeepEqual(after, before) {
				t.Errorf("actions after rollback=%v want=%v err=%v", after, before, err)
			}
			if ids := actionTargetIDs(t, db, survivor); !slices.Equal(ids, []int{a}) {
				t.Errorf("surviving targets=%v want=[%d]", ids, a)
			}
			if ids := actionTargetIDs(t, db, missing.ID); len(ids) != 0 {
				t.Errorf("missing action targets=%v want=[]", ids)
			}
			if err := repo.UpdateAction(ctx, &missing); err != nil {
				t.Errorf("standalone update of missing row: %v", err)
			}
			t.Logf("step=%s, surviving actions=1 targets=1", step)
		})
	}
}

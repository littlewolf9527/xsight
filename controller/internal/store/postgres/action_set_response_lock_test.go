package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/littlewolf9527/xsight/controller/internal/store"
)

func TestActionSetResponseDeleteLock(t *testing.T) {
	for _, name := range []string{"DeleteActionSet", "UpdateActionSet"} {
		t.Run(name, func(t *testing.T) {
			db, parent, child, a, b := actionSetPG(t)
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			repo := db.Responses()
			if _, err := repo.CreateActionSet(ctx, &parent, &child, []int{a}); err != nil {
				t.Fatal(err)
			}
			checkActionPair(t, db, parent, child, a)
			child.ID = *parent.PairedWith
			parent.Priority, child.Priority = 7, 7

			// Pause deletion after locking the response but before cascading to either action.
			blocker, err := db.Pool().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer blocker.Rollback(context.Background())
			var id int
			if err := blocker.QueryRow(ctx, `SELECT id FROM responses WHERE id=$1 FOR UPDATE`, parent.ResponseID).Scan(&id); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() {
				if name == "DeleteActionSet" {
					done <- repo.DeleteActionSet(ctx, parent.ID, parent.PairedWith)
				} else {
					done <- repo.UpdateActionSet(ctx, &parent, &child, []int{b})
				}
			}()
			waitActionLocks(t, ctx, blocker, 1)
			// A third connection must be able to lock both rows in the same statement.
			probe, err := db.Pool().Exec(ctx, `SELECT id FROM response_actions WHERE id IN ($1, $2) FOR UPDATE NOWAIT`, parent.ID, child.ID)
			if err != nil || probe.RowsAffected() != 2 {
				t.Fatalf("NOWAIT locked %d actions, want 2: %v", probe.RowsAffected(), err)
			}
			if _, err := blocker.Exec(ctx, `DELETE FROM responses WHERE id=$1`, id); err != nil {
				t.Fatal(err)
			}
			if err := blocker.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			select {
			case err = <-done:
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			if name == "DeleteActionSet" {
				if err != nil {
					t.Fatalf("delete after cascade: %v", err)
				}
			} else if failure, ok := errors.AsType[*store.ActionSetError](err); !ok || failure.Step != store.ActionParentRow || !errors.Is(err, pgx.ErrNoRows) {
				t.Fatalf("update after cascade: %v, want missing parent", err)
			}
			t.Logf("blocked writers=1 NOWAIT rows=%d result=%v", probe.RowsAffected(), err)
			rows, err := repo.ListActions(ctx, id)
			if err != nil || len(rows) != 0 {
				t.Fatalf("remaining actions=%d err=%v", len(rows), err)
			}
		})
	}
}

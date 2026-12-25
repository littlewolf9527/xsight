package storetest

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/littlewolf9527/xsight/controller/internal/store"
)

// The caller supplies isolated rows and targets and publishes them only on
// success. Sequences and fault counters belong to the outer fixture.
func CreateActionSet(ctx context.Context, rows store.ResponseRepo, targets store.XDropTargetRepo, parent, child *store.ResponseAction, ids []int) (int, error) {
	row := *parent
	row.PairedWith = nil
	id, err := rows.CreateAction(ctx, &row)
	if err != nil {
		return 0, &store.ActionSetError{Step: store.ActionParentRow, Err: err}
	}
	row.ID = id
	writeTargets := row.ActionType == store.ActionTypeXDrop && len(ids) > 0
	if writeTargets {
		if err := targets.Set(ctx, id, ids); err != nil {
			return 0, &store.ActionSetError{Step: store.ActionParentTargets, Err: err}
		}
	}
	if child != nil {
		pair, err := rows.CreateAction(ctx, child)
		if err != nil {
			return 0, &store.ActionSetError{Step: store.ActionChildRow, Err: fmt.Errorf("create paired action for parent action %d: %w", id, err)}
		}
		if writeTargets {
			if err := targets.Set(ctx, pair, ids); err != nil {
				return 0, &store.ActionSetError{Step: store.ActionChildTargets, Err: fmt.Errorf("paired action %d: %w", pair, err)}
			}
		}
		if err := rows.SetPairedWith(ctx, id, &pair); err != nil {
			return 0, &store.ActionSetError{Step: store.ActionPairLink, Err: fmt.Errorf("link parent action %d to paired action %d: %w", id, pair, err)}
		}
		row.PairedWith = &pair
	}
	*parent = row
	return id, nil
}

func UpdateActionSet(ctx context.Context, rows store.ResponseRepo, targets store.XDropTargetRepo, parent, child *store.ResponseAction, ids []int) error {
	// Some fixtures upsert on UpdateAction and use different errors for missing rows.
	update := func(a *store.ResponseAction) error {
		current, err := rows.GetAction(ctx, a.ID)
		if err != nil {
			if current == nil && (errors.Is(err, pgx.ErrNoRows) || err.Error() == "action not found" ||
				err.Error() == "missing" || err.Error() == fmt.Sprintf("missing Actions %d", a.ID)) {
				return pgx.ErrNoRows
			}
			return err
		}
		if current == nil {
			return pgx.ErrNoRows
		}
		return rows.UpdateAction(ctx, a)
	}
	if err := update(parent); err != nil {
		return &store.ActionSetError{Step: store.ActionParentRow, Err: err}
	}
	if parent.ActionType != store.ActionTypeXDrop {
		ids = nil
	}
	if err := targets.Set(ctx, parent.ID, ids); err != nil {
		return &store.ActionSetError{Step: store.ActionParentTargets, Err: err}
	}
	if child != nil {
		if err := update(child); err != nil {
			return &store.ActionSetError{Step: store.ActionChildRow, Err: fmt.Errorf("paired action %d: %w", child.ID, err)}
		}
		if parent.ActionType == store.ActionTypeXDrop {
			if err := targets.Set(ctx, child.ID, ids); err != nil {
				return &store.ActionSetError{Step: store.ActionChildTargets, Err: fmt.Errorf("paired action %d: %w", child.ID, err)}
			}
		}
	}
	return nil
}

func DeleteActionSet(ctx context.Context, rows store.ResponseRepo, id int, pairedID *int) error {
	if pairedID != nil {
		if err := rows.DeleteAction(ctx, *pairedID); err != nil {
			return &store.ActionSetError{Step: store.ActionChildRow, Err: err}
		}
	}
	if err := rows.DeleteAction(ctx, id); err != nil {
		return &store.ActionSetError{Step: store.ActionParentRow, Err: err}
	}
	return nil
}

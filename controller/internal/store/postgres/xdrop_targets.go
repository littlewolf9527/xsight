package postgres

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/littlewolf9527/xsight/controller/internal/store"
)

type xdropTargetRepo struct{ pool *pgxpool.Pool }

func (r *xdropTargetRepo) List(ctx context.Context, actionID int) ([]store.XDropConnector, error) {
	rows, err := r.pool.Query(ctx,
		`SELECT c.id, c.name, c.api_url, c.api_key, c.timeout_ms, c.enabled, c.created_at, c.updated_at
		 FROM xdrop_connectors c
		 JOIN response_action_xdrop_targets t ON t.connector_id = c.id
		 WHERE t.action_id = $1
		 ORDER BY c.id`, actionID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []store.XDropConnector
	for rows.Next() {
		var c store.XDropConnector
		if err := rows.Scan(&c.ID, &c.Name, &c.APIURL, &c.APIKey,
			&c.TimeoutMs, &c.Enabled, &c.CreatedAt, &c.UpdatedAt); err != nil {
			return nil, err
		}
		list = append(list, c)
	}
	return list, rows.Err()
}

func (r *xdropTargetRepo) Set(ctx context.Context, actionID int, connectorIDs []int) error {
	_, _, err := r.Replace(ctx, actionID, connectorIDs)
	return err
}

func (r *xdropTargetRepo) Replace(ctx context.Context, actionID int, connectorIDs []int) ([]int, bool, error) {
	var previous []int
	var exists bool
	err := pgx.BeginFunc(ctx, r.pool, func(tx pgx.Tx) error {
		// Lock the action even when the target set is empty and has no rows to lock.
		var id int
		err := tx.QueryRow(ctx, `SELECT id FROM response_actions WHERE id=$1 FOR UPDATE`, actionID).Scan(&id)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		exists = err == nil
		if exists {
			rows, err := tx.Query(ctx, `SELECT connector_id FROM response_action_xdrop_targets WHERE action_id=$1 ORDER BY connector_id`, actionID)
			if err != nil {
				return err
			}
			previous, err = pgx.CollectRows(rows, pgx.RowTo[int])
			if err != nil {
				return err
			}
		}
		// For a missing action, nonempty input still reaches the foreign key check.
		return replaceXDropTargets(ctx, tx, actionID, connectorIDs)
	})
	return previous, exists, err
}

func replaceXDropTargets(ctx context.Context, tx pgx.Tx, actionID int, connectorIDs []int) error {
	// Delete existing mappings
	if _, err := tx.Exec(ctx,
		`DELETE FROM response_action_xdrop_targets WHERE action_id = $1`, actionID); err != nil {
		return fmt.Errorf("xdrop_targets delete: %w", err)
	}

	// Insert new mappings
	for _, cid := range connectorIDs {
		if _, err := tx.Exec(ctx,
			`INSERT INTO response_action_xdrop_targets (action_id, connector_id) VALUES ($1, $2)`,
			actionID, cid); err != nil {
			return fmt.Errorf("xdrop_targets insert action=%d connector=%d: %w", actionID, cid, err)
		}
	}

	return nil
}

func (r *xdropTargetRepo) CountByConnector(ctx context.Context, connectorID int) (int, error) {
	var count int
	err := r.pool.QueryRow(ctx,
		`SELECT count(*) FROM response_action_xdrop_targets WHERE connector_id = $1`, connectorID).Scan(&count)
	return count, err
}

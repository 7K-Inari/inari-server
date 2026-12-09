package catalog

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/7K-Inari/inari-server/internal/types"
)

type visibilityErrorQuerier struct {
	execCalls int
	err       error
}

func (q *visibilityErrorQuerier) Exec(context.Context, string, ...any) (pgconn.CommandTag, error) {
	q.execCalls++
	if q.execCalls == 2 {
		return pgconn.CommandTag{}, q.err
	}
	return pgconn.NewCommandTag("DELETE 0"), nil
}

func (q *visibilityErrorQuerier) Query(context.Context, string, ...any) (pgx.Rows, error) {
	return nil, errors.New("unexpected Query")
}

func (q *visibilityErrorQuerier) QueryRow(context.Context, string, ...any) pgx.Row {
	return nil
}

func TestSetVisibilityItemForeignKeyClassification(t *testing.T) {
	itemFK := &pgconn.PgError{Code: "23503", ConstraintName: "catalog_visibility_item_id_fkey"}
	for _, tc := range []struct {
		name       string
		err        error
		wantMapped bool
	}{
		{name: "item foreign key", err: itemFK, wantMapped: true},
		{name: "wrapped item foreign key", err: fmt.Errorf("insert visibility: %w", itemFK), wantMapped: true},
		{name: "other foreign key", err: &pgconn.PgError{Code: "23503", ConstraintName: "another_fkey"}},
		{name: "same constraint different SQLSTATE", err: &pgconn.PgError{Code: "23505", ConstraintName: "catalog_visibility_item_id_fkey"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			querier := &visibilityErrorQuerier{err: tc.err}
			err := NewStore().SetVisibility(context.Background(), querier, []types.VisibilityRule{{ItemID: "core/missing", OrgID: "org:1"}})
			if err == nil {
				t.Fatal("SetVisibility returned nil for an INSERT failure")
			}
			if got := errors.Is(err, ErrItemNotFound); got != tc.wantMapped {
				t.Errorf("errors.Is(err, ErrItemNotFound) = %v, want %v; err = %v", got, tc.wantMapped, err)
			}
			if !tc.wantMapped && !errors.Is(err, tc.err) {
				t.Errorf("unrelated database error was not preserved: %v", err)
			}
			if querier.execCalls != 2 {
				t.Errorf("Exec calls = %d, want DELETE then INSERT", querier.execCalls)
			}
		})
	}
}

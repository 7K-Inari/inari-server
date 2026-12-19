package db

import (
	"errors"
	"fmt"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

type sqlStateError struct{ code string }

func (e *sqlStateError) Error() string    { return "database error" }
func (e *sqlStateError) SQLState() string { return e.code }

func TestIsUniqueViolation(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{name: "nil", err: nil, want: false},
		{name: "plain error", err: errors.New("ordinary failure"), want: false},
		{name: "pgconn unique violation", err: &pgconn.PgError{Code: "23505"}, want: true},
		{name: "wrapped pgconn unique violation", err: fmt.Errorf("insert row: %w", &pgconn.PgError{Code: "23505"}), want: true},
		{name: "other pgconn SQLSTATE", err: &pgconn.PgError{Code: "23503"}, want: false},
		{name: "SQLState implementation", err: &sqlStateError{code: "23505"}, want: true},
		{name: "wrapped SQLState implementation", err: fmt.Errorf("update row: %w", &sqlStateError{code: "23505"}), want: true},
		{name: "other SQLState implementation", err: &sqlStateError{code: "22P02"}, want: false},
		{name: "constraint name is irrelevant", err: &pgconn.PgError{Code: "23505", ConstraintName: "any_unique_constraint"}, want: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := IsUniqueViolation(tc.err); got != tc.want {
				t.Errorf("IsUniqueViolation(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}

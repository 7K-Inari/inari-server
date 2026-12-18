package db

import "errors"

// IsUniqueViolation reports whether err wraps a PostgreSQL unique-constraint
// violation (SQLSTATE 23505). pgconn.PgError and pgx's wrapped errors satisfy
// the SQLState interface.
func IsUniqueViolation(err error) bool {
	if err == nil {
		return false
	}
	var pgErr interface{ SQLState() string }
	return errors.As(err, &pgErr) && pgErr.SQLState() == "23505"
}

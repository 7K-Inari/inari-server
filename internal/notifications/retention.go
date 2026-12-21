package notifications

import (
	"context"
	"errors"
	"time"

	"github.com/7K-Inari/inari-server/internal/db"
)

// PruneDeliveries deletes one bounded batch of old terminal deliveries.
// Retryable, pending, and recent rows are always preserved.
func (s *Store) PruneDeliveries(ctx context.Context, q db.Querier, before time.Time, batch int) (int, error) {
	if before.IsZero() || batch <= 0 || batch > 500 {
		return 0, errors.New("notifications: retention cutoff and batch between 1 and 500 are required")
	}
	tag, err := q.Exec(ctx, `DELETE FROM notification_deliveries WHERE id IN (
		SELECT id FROM notification_deliveries
		WHERE created_at < $1
		  AND (status = 'delivered' OR (status = 'failed' AND attempts >= $2))
		ORDER BY created_at, id LIMIT $3)`, before, maxAttempts, batch)
	if err != nil {
		return 0, err
	}
	return int(tag.RowsAffected()), nil
}

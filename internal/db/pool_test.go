package db

import (
	"context"

	"github.com/jackc/pgx/v5/pgxpool"
)

func newLazyTestPool(cfg PoolConfig) (*pgxpool.Pool, error) {
	pgxCfg, err := pgxpool.ParseConfig("postgres://127.0.0.1:1/inari?sslmode=disable")
	if err != nil {
		return nil, err
	}
	if err := cfg.ApplyTo(pgxCfg); err != nil {
		return nil, err
	}
	return pgxpool.NewWithConfig(context.Background(), pgxCfg)
}

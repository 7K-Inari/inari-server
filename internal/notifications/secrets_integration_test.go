//go:build integration

package notifications_test

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/7K-Inari/inari-server/internal/audit"
	"github.com/7K-Inari/inari-server/internal/cryptoenvelope"
	"github.com/7K-Inari/inari-server/internal/db"
	"github.com/7K-Inari/inari-server/internal/notifications"
	"github.com/7K-Inari/inari-server/internal/types"
)

func encryptedService(t *testing.T, database *db.DB, key byte) *notifications.Service {
	t.Helper()
	cipher, err := cryptoenvelope.New(bytes.Repeat([]byte{key}, cryptoenvelope.KeySize))
	if err != nil {
		t.Fatal(err)
	}
	notifications.AllowPrivateEndpoints = true
	t.Cleanup(func() { notifications.AllowPrivateEndpoints = false })
	return notifications.NewService(database, notifications.NewStore(cipher), audit.NewStore(), nil, nil)
}

func TestNotificationSecretEncryptedAtRestAndFailClosed(t *testing.T) {
	database := itDB(t)
	ctx := context.Background()
	var columns string
	if err := database.Pool.QueryRow(ctx, `SELECT string_agg(column_name,',' ORDER BY ordinal_position)
		FROM information_schema.columns WHERE table_schema='public' AND table_name='notification_endpoints'`).Scan(&columns); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(columns, "secret,") || !strings.Contains(columns, "secret_enc") {
		t.Fatalf("plaintext notification schema remains: %s", columns)
	}

	canary := "hmac-canary-not-in-storage"
	svc := encryptedService(t, database, 0x42)
	ep, err := svc.CreateEndpoint(ctx, "user-1", "org:1", notifications.EndpointInput{
		Name: "signed", Kind: types.NotificationKindWebhook, URL: "https://example.io/hook", Secret: canary,
	})
	if err != nil {
		t.Fatal(err)
	}
	var secretEnc, dekEnc []byte
	if err := database.Pool.QueryRow(ctx, `SELECT secret_enc,secret_dek_enc FROM notification_endpoints WHERE id=$1`, ep.ID).Scan(&secretEnc, &dekEnc); err != nil {
		t.Fatal(err)
	}
	if len(secretEnc) == 0 || len(dekEnc) == 0 || bytes.Contains(secretEnc, []byte(canary)) || bytes.Contains(dekEnc, []byte(canary)) {
		t.Fatalf("plaintext or empty ciphertext at rest: data=%x dek=%x", secretEnc, dekEnc)
	}
	got, err := svc.GetEndpoint(ctx, "org:1", ep.ID)
	if err != nil || got.Secret != canary {
		t.Fatalf("decrypt = %+v, %v", got, err)
	}
	raw, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte(canary)) || bytes.Contains(raw, []byte("secret_enc")) || bytes.Contains(raw, []byte("dek")) {
		t.Fatalf("secret leaked in JSON: %s", raw)
	}

	wrong := encryptedService(t, database, 0x24)
	if _, err := wrong.GetEndpoint(ctx, "org:1", ep.ID); err == nil {
		t.Fatal("wrong KEK decrypted endpoint")
	}
	missing := newService(t, database, nil, nil)
	if _, err := missing.GetEndpoint(ctx, "org:1", ep.ID); err == nil {
		t.Fatal("missing cipher decrypted endpoint")
	}

	if _, err := svc.UpdateEndpoint(ctx, "user-1", "org:1", ep.ID, notifications.EndpointInput{Name: "renamed"}); err != nil {
		t.Fatal(err)
	}
	got, err = svc.GetEndpoint(ctx, "org:1", ep.ID)
	if err != nil || got.Secret != canary {
		t.Fatalf("update preservation = %+v, %v", got, err)
	}
	before := append([]byte(nil), secretEnc...)
	newSecret := "rotated-hmac-canary"
	if _, err := svc.UpdateEndpoint(ctx, "user-1", "org:1", ep.ID, notifications.EndpointInput{Secret: newSecret}); err != nil {
		t.Fatal(err)
	}
	if err := database.Pool.QueryRow(ctx, `SELECT secret_enc FROM notification_endpoints WHERE id=$1`, ep.ID).Scan(&secretEnc); err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(before, secretEnc) {
		t.Fatal("rotation did not produce fresh ciphertext/DEK")
	}

	other, err := svc.CreateEndpoint(ctx, "user-1", "org:1", notifications.EndpointInput{Name: "other", Kind: types.NotificationKindWebhook, URL: "https://example.net/hook", Secret: "other-secret"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.Pool.Exec(ctx, `UPDATE notification_endpoints SET secret_enc=(SELECT secret_enc FROM notification_endpoints WHERE id=$2), secret_dek_enc=(SELECT secret_dek_enc FROM notification_endpoints WHERE id=$2) WHERE id=$1`, ep.ID, other.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.GetEndpoint(ctx, "org:1", ep.ID); err == nil {
		t.Fatal("cross-row/AAD substitution decrypted")
	}
}

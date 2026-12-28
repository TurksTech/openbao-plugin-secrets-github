package github

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/openbao/openbao/sdk/v2/logical"
)

func generateTestKeyPEM(t *testing.T) (*rsa.PrivateKey, string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	block := &pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(key),
	}
	return key, string(pem.EncodeToMemory(block))
}

func TestEndToEndConfigRolesAndTokenMinting(t *testing.T) {
	ctx := context.Background()
	privKey, pemKey := generateTestKeyPEM(t)

	var lastReqBody struct {
		Repositories []string          `json:"repositories"`
		Permissions  map[string]string `json:"permissions"`
	}
	var lastAuthHeader string

	mockGH := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/app/installations/98765/access_tokens" {
			http.Error(w, "unexpected path", http.StatusNotFound)
			return
		}
		lastAuthHeader = r.Header.Get("Authorization")
		if err := json.NewDecoder(r.Body).Decode(&lastReqBody); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"token":       "ghs_test_ephemeral_token",
			"expires_at":  "2026-12-28T21:00:00Z",
			"permissions": lastReqBody.Permissions,
		})
	}))
	defer mockGH.Close()

	storage := &logical.InmemStorage{}
	b, err := Factory(ctx, &logical.BackendConfig{StorageView: storage})
	if err != nil {
		t.Fatalf("Factory failed: %v", err)
	}

	// 1. Write config
	resp, err := b.HandleRequest(ctx, &logical.Request{
		Operation: logical.CreateOperation,
		Path:      "config",
		Storage:   storage,
		Data: map[string]any{
			"app_id":          int64(12345),
			"installation_id": int64(98765),
			"private_key":     pemKey,
			"base_url":        mockGH.URL,
		},
	})
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("config write failed: err=%v resp=%+v", err, resp)
	}

	// 2. Read config must never expose private_key
	resp, err = b.HandleRequest(ctx, &logical.Request{
		Operation: logical.ReadOperation,
		Path:      "config",
		Storage:   storage,
	})
	if err != nil || resp == nil {
		t.Fatalf("config read failed: %v", err)
	}
	if _, leaked := resp.Data["private_key"]; leaked {
		t.Fatalf("private_key must never be returned by config read")
	}
	if resp.Data["private_key_configured"] != true {
		t.Fatalf("expected private_key_configured=true, got %+v", resp.Data)
	}

	// 3. Create role with repo & permission ceilings
	resp, err = b.HandleRequest(ctx, &logical.Request{
		Operation: logical.CreateOperation,
		Path:      "roles/ci-worker",
		Storage:   storage,
		Data: map[string]any{
			"repositories": "app-one,app-two",
			"permissions": map[string]string{
				"contents":      "write",
				"issues":        "write",
				"pull_requests": "write",
				"checks":        "read",
			},
		},
	})
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("role write failed: err=%v resp=%+v", err, resp)
	}

	// 4. Mint token narrowed to single repo + narrower permissions -> succeeds
	resp, err = b.HandleRequest(ctx, &logical.Request{
		Operation: logical.UpdateOperation,
		Path:      "token/ci-worker",
		Storage:   storage,
		Data: map[string]any{
			"repositories": "app-one",
			"permissions": map[string]string{
				"contents": "read",
				"checks":   "read",
			},
		},
	})
	if err != nil || resp == nil || resp.IsError() {
		t.Fatalf("token mint failed: err=%v resp=%+v", err, resp)
	}
	if resp.Data["token"] != "ghs_test_ephemeral_token" {
		t.Fatalf("unexpected token: %v", resp.Data["token"])
	}
	if len(lastReqBody.Repositories) != 1 || lastReqBody.Repositories[0] != "app-one" {
		t.Fatalf("expected single narrowed repo app-one, got %v", lastReqBody.Repositories)
	}
	verifyRS256JWT(t, strings.TrimPrefix(lastAuthHeader, "Bearer "), &privKey.PublicKey)

	// 5. Reject unauthorized repo
	resp, err = b.HandleRequest(ctx, &logical.Request{
		Operation: logical.UpdateOperation,
		Path:      "token/ci-worker",
		Storage:   storage,
		Data:      map[string]any{"repositories": "secret-infra"},
	})
	if err != nil || resp == nil || !resp.IsError() {
		t.Fatalf("expected error for unauthorized repository, got err=%v resp=%+v", err, resp)
	}

	// 6. Reject permission escalation (checks: read -> write)
	resp, err = b.HandleRequest(ctx, &logical.Request{
		Operation: logical.UpdateOperation,
		Path:      "token/ci-worker",
		Storage:   storage,
		Data:      map[string]any{"permissions": map[string]string{"checks": "write"}},
	})
	if err != nil || resp == nil || !resp.IsError() {
		t.Fatalf("expected error for permission escalation, got err=%v resp=%+v", err, resp)
	}

	// 7. Reject undeclared permission
	resp, err = b.HandleRequest(ctx, &logical.Request{
		Operation: logical.UpdateOperation,
		Path:      "token/ci-worker",
		Storage:   storage,
		Data:      map[string]any{"permissions": map[string]string{"administration": "write"}},
	})
	if err != nil || resp == nil || !resp.IsError() {
		t.Fatalf("expected error for undeclared permission, got err=%v resp=%+v", err, resp)
	}
}

func verifyRS256JWT(t *testing.T, token string, pub *rsa.PublicKey) {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("invalid JWT format: %q", token)
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatalf("decode jwt sig: %v", err)
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sig); err != nil {
		t.Fatalf("invalid RS256 JWT signature: %v", err)
	}
}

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
	"fmt"
	"strings"
	"time"

	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/logical"
)

const (
	configStorageKey = "config"
	defaultBaseURL   = "https://api.github.com"
)

type appConfig struct {
	AppID          int64  `json:"app_id"`
	InstallationID int64  `json:"installation_id,omitempty"`
	PrivateKey     string `json:"private_key"`
	BaseURL        string `json:"base_url"`
}

func (b *Backend) pathConfig() *framework.Path {
	return &framework.Path{
		Pattern: "config$",
		DisplayAttrs: &framework.DisplayAttributes{
			OperationPrefix: "github",
		},
		Fields: map[string]*framework.FieldSchema{
			"app_id": {
				Type:        framework.TypeInt64,
				Description: "GitHub App ID.",
				Required:    true,
			},
			"installation_id": {
				Type:        framework.TypeInt64,
				Description: "Optional default GitHub App Installation ID (can be overridden per role).",
			},
			"private_key": {
				Type:        framework.TypeString,
				Description: "PEM-encoded RSA private key (PKCS#1 or PKCS#8) for the GitHub App.",
				Required:    true,
				DisplayAttrs: &framework.DisplayAttributes{
					Sensitive: true,
				},
			},
			"base_url": {
				Type:        framework.TypeString,
				Description: "GitHub REST API base URL (defaults to https://api.github.com).",
				Default:     defaultBaseURL,
			},
		},
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.CreateOperation: &framework.PathOperation{Callback: b.handleConfigWrite},
			logical.UpdateOperation: &framework.PathOperation{Callback: b.handleConfigWrite},
			logical.ReadOperation:   &framework.PathOperation{Callback: b.handleConfigRead},
			logical.DeleteOperation: &framework.PathOperation{Callback: b.handleConfigDelete},
		},
		ExistenceCheck: b.configExistenceCheck,
	}
}

func (b *Backend) configExistenceCheck(ctx context.Context, req *logical.Request, _ *framework.FieldData) (bool, error) {
	entry, err := req.Storage.Get(ctx, configStorageKey)
	if err != nil {
		return false, err
	}
	return entry != nil, nil
}

func (b *Backend) handleConfigWrite(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	cfg, err := b.readConfig(ctx, req.Storage)
	if err != nil {
		return nil, err
	}
	if cfg == nil {
		cfg = &appConfig{BaseURL: defaultBaseURL}
	}

	if v, ok := d.GetOk("app_id"); ok {
		cfg.AppID = v.(int64)
	}
	if v, ok := d.GetOk("installation_id"); ok {
		cfg.InstallationID = v.(int64)
	}
	if v, ok := d.GetOk("private_key"); ok {
		pk := strings.TrimSpace(v.(string))
		if _, err := parseRSAPrivateKey(pk); err != nil {
			return logical.ErrorResponse("invalid private_key: %v", err), nil
		}
		cfg.PrivateKey = pk
	}
	if v, ok := d.GetOk("base_url"); ok {
		cfg.BaseURL = strings.TrimRight(strings.TrimSpace(v.(string)), "/")
	}
	if cfg.BaseURL == "" {
		cfg.BaseURL = defaultBaseURL
	}

	if cfg.AppID <= 0 {
		return logical.ErrorResponse("app_id must be a positive integer"), nil
	}
	if cfg.PrivateKey == "" {
		return logical.ErrorResponse("private_key is required"), nil
	}

	entry, err := logical.StorageEntryJSON(configStorageKey, cfg)
	if err != nil {
		return nil, err
	}
	if err := req.Storage.Put(ctx, entry); err != nil {
		return nil, err
	}
	return nil, nil
}

func (b *Backend) handleConfigRead(ctx context.Context, req *logical.Request, _ *framework.FieldData) (*logical.Response, error) {
	cfg, err := b.readConfig(ctx, req.Storage)
	if err != nil || cfg == nil {
		return nil, err
	}
	return &logical.Response{
		Data: map[string]any{
			"app_id":                 cfg.AppID,
			"installation_id":        cfg.InstallationID,
			"base_url":               cfg.BaseURL,
			"private_key_configured": cfg.PrivateKey != "",
		},
	}, nil
}

func (b *Backend) handleConfigDelete(ctx context.Context, req *logical.Request, _ *framework.FieldData) (*logical.Response, error) {
	return nil, req.Storage.Delete(ctx, configStorageKey)
}

func (b *Backend) readConfig(ctx context.Context, s logical.Storage) (*appConfig, error) {
	entry, err := s.Get(ctx, configStorageKey)
	if err != nil || entry == nil {
		return nil, err
	}
	var cfg appConfig
	if err := entry.DecodeJSON(&cfg); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func parseRSAPrivateKey(pemStr string) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode([]byte(pemStr))
	if block == nil {
		return nil, fmt.Errorf("failed to decode PEM block")
	}
	if k, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return k, nil
	}
	anyKey, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("unsupported private key format (expected RSA PKCS#1 or PKCS#8): %w", err)
	}
	rsaKey, ok := anyKey.(*rsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("private key is not RSA")
	}
	return rsaKey, nil
}

// signAppJWT signs a short-lived RS256 GitHub App JWT using only Go stdlib.
func signAppJWT(appID int64, key *rsa.PrivateKey, now time.Time) (string, error) {
	headerJSON := `{"alg":"RS256","typ":"JWT"}`
	claimsJSON, err := json.Marshal(map[string]any{
		"iat": now.Add(-60 * time.Second).Unix(),
		"exp": now.Add(9 * time.Minute).Unix(),
		"iss": fmt.Sprintf("%d", appID),
	})
	if err != nil {
		return "", err
	}

	enc := base64.RawURLEncoding
	signingInput := enc.EncodeToString([]byte(headerJSON)) + "." + enc.EncodeToString(claimsJSON)
	digest := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		return "", err
	}
	return signingInput + "." + enc.EncodeToString(sig), nil
}

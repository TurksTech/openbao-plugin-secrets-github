package github

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/logical"
)

func (b *Backend) pathToken() *framework.Path {
	return &framework.Path{
		Pattern: "token/" + framework.GenericNameRegex("role") + "$",
		Fields: map[string]*framework.FieldSchema{
			"role": {
				Type:        framework.TypeLowerCaseString,
				Description: "Configured role name defining allowed repositories and permission ceilings.",
				Required:    true,
			},
			"repositories": {
				Type:        framework.TypeCommaStringSlice,
				Description: "Optional subset of repositories to scope the minted token to.",
			},
			"permissions": {
				Type:        framework.TypeKVPairs,
				Description: "Optional narrower permission map within the role's permission ceiling.",
			},
		},
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.CreateOperation: &framework.PathOperation{Callback: b.handleTokenMint},
			logical.UpdateOperation: &framework.PathOperation{Callback: b.handleTokenMint},
			logical.ReadOperation:   &framework.PathOperation{Callback: b.handleTokenMint},
		},
	}
}

func (b *Backend) handleTokenMint(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	roleName := d.Get("role").(string)

	cfg, err := b.readConfig(ctx, req.Storage)
	if err != nil {
		return nil, err
	}
	if cfg == nil {
		return logical.ErrorResponse("github secrets engine is not configured (write github/config first)"), nil
	}

	role, err := b.readRole(ctx, req.Storage, roleName)
	if err != nil {
		return nil, err
	}
	if role == nil {
		return logical.ErrorResponse("unknown role %q", roleName), nil
	}

	installID := role.InstallationID
	if installID == 0 {
		installID = cfg.InstallationID
	}
	if installID <= 0 {
		return logical.ErrorResponse("installation_id must be configured on config or role %q", roleName), nil
	}

	// Resolve effective repositories (caller may narrow, never widen).
	repos := role.Repositories
	if v, ok := d.GetOk("repositories"); ok {
		requested := normalizeRepos(v.([]string))
		if len(requested) > 0 {
			if len(role.Repositories) > 0 {
				for _, r := range requested {
					if !slices.Contains(role.Repositories, r) {
						return logical.ErrorResponse("repository %q is not permitted by role %q", r, roleName), nil
					}
				}
			}
			repos = requested
		}
	}

	// Resolve effective permissions (caller may narrow, never escalate).
	perms := role.Permissions
	if v, ok := d.GetOk("permissions"); ok {
		requested, err := normalizePermissions(v.(map[string]string))
		if err != nil {
			return logical.ErrorResponse("%v", err), nil
		}
		if len(requested) > 0 {
			if len(role.Permissions) > 0 {
				for k, reqLevel := range requested {
					maxLevel, allowed := role.Permissions[k]
					if !allowed {
						return logical.ErrorResponse("permission %q is not permitted by role %q", k, roleName), nil
					}
					if permissionRank[reqLevel] > permissionRank[maxLevel] {
						return logical.ErrorResponse("permission %q=%q exceeds role %q ceiling (%q)", k, reqLevel, roleName, maxLevel), nil
					}
				}
			}
			perms = requested
		}
	}

	rsaKey, err := parseRSAPrivateKey(cfg.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("parse stored private key: %w", err)
	}
	appJWT, err := signAppJWT(cfg.AppID, rsaKey, time.Now().UTC())
	if err != nil {
		return nil, fmt.Errorf("sign github app jwt: %w", err)
	}

	bodyMap := map[string]any{}
	if len(repos) > 0 {
		bodyMap["repositories"] = repos
	}
	if len(perms) > 0 {
		bodyMap["permissions"] = perms
	}
	payload, err := json.Marshal(bodyMap)
	if err != nil {
		return nil, err
	}

	endpoint := fmt.Sprintf("%s/app/installations/%d/access_tokens", cfg.BaseURL, installID)
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Accept", "application/vnd.github+json")
	httpReq.Header.Set("Authorization", "Bearer "+appJWT)
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	httpReq.Header.Set("User-Agent", "openbao-plugin-secrets-github/0.1")

	httpResp, err := b.httpClient.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("request github installation token: %w", err)
	}
	defer httpResp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(httpResp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if httpResp.StatusCode < 200 || httpResp.StatusCode >= 300 {
		return logical.ErrorResponse("github api returned status %d: %s", httpResp.StatusCode, strings.TrimSpace(string(respBytes))), nil
	}

	var ghResp struct {
		Token       string            `json:"token"`
		ExpiresAt   string            `json:"expires_at"`
		Permissions map[string]string `json:"permissions"`
	}
	if err := json.Unmarshal(respBytes, &ghResp); err != nil {
		return nil, fmt.Errorf("decode github response: %w", err)
	}

	return &logical.Response{
		Data: map[string]any{
			"token":           ghResp.Token,
			"expires_at":      ghResp.ExpiresAt,
			"installation_id": installID,
			"repositories":    repos,
			"permissions":     ghResp.Permissions,
		},
	}, nil
}

package github

import (
	"context"
	"fmt"
	"strings"

	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/logical"
)

const rolePrefix = "roles/"

type roleEntry struct {
	InstallationID int64             `json:"installation_id,omitempty"`
	Repositories   []string          `json:"repositories,omitempty"`
	Permissions    map[string]string `json:"permissions,omitempty"`
}

var permissionRank = map[string]int{
	"read":  1,
	"write": 2,
	"admin": 3,
}

func (b *Backend) pathRoleList() *framework.Path {
	return &framework.Path{
		Pattern: "roles/?$",
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.ListOperation: &framework.PathOperation{Callback: b.handleRoleList},
		},
	}
}

func (b *Backend) pathRole() *framework.Path {
	return &framework.Path{
		Pattern: "roles/" + framework.GenericNameRegex("name") + "$",
		Fields: map[string]*framework.FieldSchema{
			"name": {
				Type:        framework.TypeLowerCaseString,
				Description: "Role name.",
				Required:    true,
			},
			"installation_id": {
				Type:        framework.TypeInt64,
				Description: "Optional GitHub App Installation ID overriding config.installation_id.",
			},
			"repositories": {
				Type:        framework.TypeCommaStringSlice,
				Description: "Allowed repository names (without owner prefix). Empty allows any repo on the installation.",
			},
			"permissions": {
				Type:        framework.TypeKVPairs,
				Description: "Maximum GitHub App permission ceiling (e.g. contents=write,issues=write,pull_requests=write).",
			},
		},
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.CreateOperation: &framework.PathOperation{Callback: b.handleRoleWrite},
			logical.UpdateOperation: &framework.PathOperation{Callback: b.handleRoleWrite},
			logical.ReadOperation:   &framework.PathOperation{Callback: b.handleRoleRead},
			logical.DeleteOperation: &framework.PathOperation{Callback: b.handleRoleDelete},
		},
		ExistenceCheck: b.roleExistenceCheck,
	}
}

func (b *Backend) roleExistenceCheck(ctx context.Context, req *logical.Request, d *framework.FieldData) (bool, error) {
	entry, err := req.Storage.Get(ctx, rolePrefix+d.Get("name").(string))
	if err != nil {
		return false, err
	}
	return entry != nil, nil
}

func (b *Backend) handleRoleList(ctx context.Context, req *logical.Request, _ *framework.FieldData) (*logical.Response, error) {
	keys, err := req.Storage.List(ctx, rolePrefix)
	if err != nil {
		return nil, err
	}
	return logical.ListResponse(keys), nil
}

func (b *Backend) handleRoleWrite(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	name := d.Get("name").(string)
	role, err := b.readRole(ctx, req.Storage, name)
	if err != nil {
		return nil, err
	}
	if role == nil {
		role = &roleEntry{}
	}

	if v, ok := d.GetOk("installation_id"); ok {
		role.InstallationID = v.(int64)
	}
	if v, ok := d.GetOk("repositories"); ok {
		role.Repositories = normalizeRepos(v.([]string))
	}
	if v, ok := d.GetOk("permissions"); ok {
		perms, err := normalizePermissions(v.(map[string]string))
		if err != nil {
			return logical.ErrorResponse("%v", err), nil
		}
		role.Permissions = perms
	}

	entry, err := logical.StorageEntryJSON(rolePrefix+name, role)
	if err != nil {
		return nil, err
	}
	if err := req.Storage.Put(ctx, entry); err != nil {
		return nil, err
	}
	return nil, nil
}

func (b *Backend) handleRoleRead(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	role, err := b.readRole(ctx, req.Storage, d.Get("name").(string))
	if err != nil || role == nil {
		return nil, err
	}
	return &logical.Response{
		Data: map[string]any{
			"installation_id": role.InstallationID,
			"repositories":    role.Repositories,
			"permissions":     role.Permissions,
		},
	}, nil
}

func (b *Backend) handleRoleDelete(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	return nil, req.Storage.Delete(ctx, rolePrefix+d.Get("name").(string))
}

func (b *Backend) readRole(ctx context.Context, s logical.Storage, name string) (*roleEntry, error) {
	entry, err := s.Get(ctx, rolePrefix+name)
	if err != nil || entry == nil {
		return nil, err
	}
	var role roleEntry
	if err := entry.DecodeJSON(&role); err != nil {
		return nil, err
	}
	return &role, nil
}

func normalizeRepos(in []string) []string {
	seen := map[string]struct{}{}
	out := make([]string, 0, len(in))
	for _, r := range in {
		clean := strings.TrimSpace(r)
		// Strip accidental "owner/" prefix if caller passed "owner/repo".
		if idx := strings.LastIndex(clean, "/"); idx >= 0 {
			clean = clean[idx+1:]
		}
		if clean == "" {
			continue
		}
		if _, dup := seen[clean]; dup {
			continue
		}
		seen[clean] = struct{}{}
		out = append(out, clean)
	}
	return out
}

func normalizePermissions(in map[string]string) (map[string]string, error) {
	if len(in) == 0 {
		return nil, nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		key := strings.ToLower(strings.TrimSpace(k))
		val := strings.ToLower(strings.TrimSpace(v))
		if _, ok := permissionRank[val]; !ok {
			return nil, fmt.Errorf("invalid permission level %q for %q (expected read, write, or admin)", v, k)
		}
		out[key] = val
	}
	return out, nil
}

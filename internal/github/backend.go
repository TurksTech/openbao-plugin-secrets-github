package github

import (
	"context"
	"net/http"
	"time"

	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/logical"
)

const backendHelp = `
The GitHub secrets engine dynamically mints short-lived (1 hour),
repository- and permission-scoped GitHub App installation access tokens.
`

// Backend implements the OpenBao logical.Backend for GitHub App token brokering.
type Backend struct {
	*framework.Backend
	httpClient *http.Client
}

// Factory constructs a new GitHub secrets backend.
func Factory(ctx context.Context, conf *logical.BackendConfig) (logical.Backend, error) {
	b := newBackend()
	if err := b.Setup(ctx, conf); err != nil {
		return nil, err
	}
	return b, nil
}

func newBackend() *Backend {
	b := &Backend{
		httpClient: &http.Client{Timeout: 15 * time.Second},
	}
	b.Backend = &framework.Backend{
		Help:        backendHelp,
		BackendType: logical.TypeLogical,
		PathsSpecial: &logical.Paths{
			SealWrapStorage: []string{
				"config",
			},
		},
		Paths: framework.PathAppend(
			[]*framework.Path{
				b.pathConfig(),
				b.pathRoleList(),
				b.pathRole(),
				b.pathToken(),
			},
		),
	}
	return b
}

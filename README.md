# openbao-plugin-secrets-github

A minimal, MIT-licensed [OpenBao](https://openbao.org) secrets engine plugin that dynamically mints short-lived (1 hour), repository- and permission-scoped GitHub App installation access tokens.

Designed for OpenBao 2.x declarative OCI plugin auto-download (`plugin_auto_download = true`), with zero external JWT dependencies (pure Go stdlib RS256 signing).

## Declarative OpenBao Configuration

```hcl
plugin_directory     = "/openbao/plugins"
plugin_auto_download = true
plugin_auto_register = true

plugin "secret" "github" {
  image       = "ghcr.io/turkstech/openbao-plugin-secrets-github:v0.1.0@sha256:<digest>"
  version     = "v0.1.0"
  binary_name = "openbao-plugin-secrets-github"
}
```

## Usage

### 1. Enable the secrets engine
```bash
bao secrets enable -path=github github
```

### 2. Configure the GitHub App
```bash
bao write github/config \
  app_id=123456 \
  installation_id=98765432 \
  private_key=@/path/to/github-app.private-key.pem
```

### 3. Define a least-privilege role
```bash
bao write github/roles/ci \
  repositories="repo-a,repo-b" \
  permissions='{"contents":"write","issues":"write","pull_requests":"write","checks":"read","metadata":"read"}'
```

### 4. Mint a scoped 1-hour installation token on demand
Callers may narrow `repositories` or `permissions` to a strict subset of the role ceiling, but can never widen or escalate them:
```bash
# Uses full role scope
bao write github/token/ci

# Narrowed to a single repository and read-only checks
bao write github/token/ci \
  repositories="repo-a" \
  permissions='{"contents":"write","pull_requests":"write"}'
```

### Example OpenBao Policy
```hcl
path "github/token/ci" {
  capabilities = ["create", "update", "read"]
}
```

## License

MIT — see [LICENSE](LICENSE).

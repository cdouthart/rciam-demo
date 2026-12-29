# Glass-Box MCP Auth Workbench

A self-contained, single-binary Go web application demonstrating **OAuth 2.1**, **RFC 8693 On-Behalf-Of (OBO) Token Exchange**, **Non-Human Identity (NHI) Client Credentials**, **RFC 7009 Revocation**, **RFC 7662 Active Introspection**, and **RFC 9728 Protected Resource Metadata** for **Model Context Protocol (MCP)** servers.

Designed to work **offline immediately** with its built-in **Mock OIDC Provider (`--mock-idp`)** or live against **rCIAM**.

---

## Architecture

Single binary running on `http://localhost:8888`:

- **Web Dashboard (`/`)**: Embedded dark-mode 3-column UI updated live over Server-Sent Events (`/events`).
- **Orchestrator Agent (`/api/...`, `/auth/callback`)**: Manages PKCE S256 login, RFC 8693 token exchanges, NHI client-credentials grants, RFC 7009 revocations, and an in-memory lineage tree.
- **Streamable HTTP MCP Server (`/mcp`)**: Exposes `/.well-known/oauth-protected-resource` (RFC 9728) and three tools:
  - `read_docs` (`mcp:read`)
  - `delete_docs` (`mcp:admin`)
  - `reindex_corpus` (`mcp:index`)
- **Optional Built-in Mock OIDC Provider (`/mock-idp/...`)**: Enabled with `--mock-idp` or `MOCK_IDP=true`.

---

## Quick Start (Offline Mock Mode)

```bash
go run ./cmd/server --mock-idp
```

Open `http://localhost:8888` and click through Steps 1 → 6 in the **Interactive Scenario Runner**.

---

## Running Against Live rCIAM

1. Run the setup script (uses the local `rciam` CLI to provision the `mcp-demo` tenant, protected resource `http://localhost:8888/mcp`, clients `mcp-workbench-agent` and `svc-indexer-bot`, and demo user `alice@demo.local`):

```bash
./scripts/setup-rciam.sh
```

2. Copy `.env.example` to `.env` (already configured for `http://localhost:8080/t/mcp-demo`):

```bash
cp .env.example .env
go run ./cmd/server
```

3. Open `http://localhost:8888` and sign in as `alice@demo.local` / `DemoPassword123!`.

---

## Configuration

| Env Var | Default | Description |
| :--- | :--- | :--- |
| `LISTEN_ADDR` | `:8888` | HTTP bind address (`--addr` flag) |
| `BASE_URL` | `http://localhost:8888` | Public base URL of the workbench |
| `MOCK_IDP` | `false` | Enable built-in Mock OIDC Provider (`--mock-idp` flag) |
| `OIDC_ISSUER` | `http://localhost:8080/t/mcp-demo` | OIDC Provider issuer URL |
| `OIDC_CLIENT_ID` | `mcp-workbench-agent` | Confidential client ID for User + OBO flows |
| `OIDC_CLIENT_SECRET` | `workbench-demo-secret` | Client secret for `OIDC_CLIENT_ID` |
| `NHI_CLIENT_ID` | `svc-indexer-bot` | Confidential client ID for autonomous NHI jobs |
| `NHI_CLIENT_SECRET` | `indexer-bot-secret` | Client secret for `NHI_CLIENT_ID` |
| `MCP_RESOURCE_URI` | `http://localhost:8888/mcp` | RFC 8707 `resource` identifier |

---

## Build & Test

```bash
go test -v ./...
go build -o bin/mcp-auth-workbench ./cmd/server
./bin/mcp-auth-workbench --mock-idp
```

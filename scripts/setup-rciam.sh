#!/usr/bin/env bash
set -euo pipefail

RCIAM_CLI="${RCIAM_CLI:-/home/cdouthart/dev/rCIAM/target/debug/rciam}"
TENANT="${TENANT:-mcp-demo}"
ISSUER="${OIDC_ISSUER:-http://localhost:8080/t/${TENANT}}"
MCP_RESOURCE="${MCP_RESOURCE_URI:-http://localhost:8888/mcp}"
REDIRECT_URI="${REDIRECT_URI:-http://localhost:8888/auth/callback}"

echo "==> 1. Upserting tenant '${TENANT}'..."
cat <<JSON | "${RCIAM_CLI}" tenant upsert -f -
{
  "slug": "${TENANT}",
  "display_name": "MCP Auth Workbench Demo",
  "issuer": "${ISSUER}",
  "enabled": true
}
JSON

echo "==> 2. Updating tenant settings (grants, scopes, token exchange, resource policy)..."
cat <<JSON | "${RCIAM_CLI}" -t "${TENANT}" tenant update-settings -f -
{
  "access_token_ttl_secs": 900,
  "id_token_ttl_secs": 900,
  "refresh_token_ttl_secs": 86400,
  "require_pkce_for_public_clients": true,
  "allowed_grants": [
    "authorization_code",
    "client_credentials",
    "refresh_token",
    "urn:ietf:params:oauth:grant-type:token-exchange"
  ],
  "supported_scopes": [
    { "name": "openid", "description": "OIDC subject identifier", "standard": true },
    { "name": "profile", "description": "Basic user profile claims", "standard": true },
    { "name": "email", "description": "Email address", "standard": true },
    { "name": "offline_access", "description": "Refresh tokens", "standard": true },
    { "name": "mcp:read", "description": "Read MCP docs", "standard": false },
    { "name": "mcp:write", "description": "Write MCP docs", "standard": false },
    { "name": "mcp:admin", "description": "Delete MCP docs (admin)", "standard": false },
    { "name": "mcp:index", "description": "Reindex corpus (NHI)", "standard": false }
  ],
  "resource_policy": {
    "default_client_access": "allow_by_default",
    "require_registered_resources": true
  },
  "token_exchange": {
    "enabled": true,
    "allow_impersonation": false,
    "require_actor_token": false,
    "require_scope_downscoping": true,
    "max_delegation_depth": 3,
    "max_ttl_secs": 300,
    "blocked_scopes": ["rciam:admin", "rciam:admin:global", "offline_access"],
    "allowed_audiences": ["${MCP_RESOURCE}", "http://localhost:8080/mcp"]
  }
}
JSON

echo "==> 3. Registering RFC 8707 protected resource '${MCP_RESOURCE}'..."
cat <<JSON | "${RCIAM_CLI}" -t "${TENANT}" resource upsert -f -
{
  "identifier": "${MCP_RESOURCE}",
  "name": "Glass-Box MCP Server",
  "description": "Embedded Streamable HTTP MCP Server for OAuth 2.1 Workbench",
  "allowed_scopes": "openid profile email offline_access mcp:read mcp:write mcp:admin mcp:index",
  "enabled": true
}
JSON

echo "==> 4. Upserting confidential orchestrator client 'mcp-workbench-agent'..."
cat <<JSON | "${RCIAM_CLI}" -t "${TENANT}" client upsert -f -
{
  "id": "mcp-workbench-agent",
  "name": "Glass-Box MCP Workbench Agent",
  "kind": "confidential",
  "auth_method": "client_secret_basic",
  "secret": "workbench-demo-secret",
  "redirect_uris": ["${REDIRECT_URI}"],
  "allowed_grants": [
    "authorization_code",
    "refresh_token",
    "urn:ietf:params:oauth:grant-type:token-exchange"
  ],
  "allowed_scopes": "openid profile email offline_access mcp:read mcp:write mcp:admin",
  "consent_required": false,
  "enabled": true,
  "obo_policy": {
    "allow_impersonation": false,
    "require_actor_token": false,
    "allowed_audiences": ["${MCP_RESOURCE}", "http://localhost:8080/mcp"]
  }
}
JSON

echo "==> 5. Upserting autonomous NHI client 'svc-indexer-bot'..."
cat <<JSON | "${RCIAM_CLI}" -t "${TENANT}" client upsert -f -
{
  "id": "svc-indexer-bot",
  "name": "Autonomous Corpus Indexer Bot (NHI)",
  "kind": "confidential",
  "auth_method": "client_secret_basic",
  "secret": "indexer-bot-secret",
  "allowed_grants": ["client_credentials"],
  "allowed_scopes": "mcp:index",
  "consent_required": false,
  "enabled": true
}
JSON

echo "==> 6. Creating demo user 'alice@demo.local' (if not already present)..."
USER_PAYLOAD='{"email":"alice@demo.local","display_name":"Alice Engineer","password":"DemoPassword123!","email_verified":true,"enabled":true}'
if ! "${RCIAM_CLI}" -t "${TENANT}" user list --search alice@demo.local | grep -q "alice@demo.local"; then
  printf '%s' "${USER_PAYLOAD}" | "${RCIAM_CLI}" api POST "/t/${TENANT}/admin/users" --input -
else
  echo "    User alice@demo.local already exists."
fi

echo "==> Done! Live rCIAM tenant '${TENANT}' is ready at ${ISSUER}."

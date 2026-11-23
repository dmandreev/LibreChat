# Real Issuerd DPoP acceptance

`MCPConnectionFactory.issuerd.manual.spec.ts` is skipped unless `ISSUERD_E2E=1`.
It exercises authorization-code + PKCE login, DPoP token/resource proofs, independent
nonce retry, read-only MCP calls, copied-Bearer rejection, and interactive reauthentication
after ephemeral key loss. It uses only the disposable `mcp-demo` realm and lab credentials.

Clone `issuerd/issuerd` locally, then set its path and the LibreChat checkout path:

```bash
export ISSUERD_DIR=/absolute/path/to/issuerd
export LIBRECHAT_DIR=/absolute/path/to/LibreChat
export COMPOSE_PROJECT_NAME=issuerd-mcp-admin
```

Start the unmodified Issuerd acceptance stack:

```bash
docker compose -f "$ISSUERD_DIR/examples/mcp-admin/docker-compose.yml" \
  up -d postgres redis issuerd setup
timeout 300 docker compose -f "$ISSUERD_DIR/examples/mcp-admin/docker-compose.yml" wait setup
issuerd_id=$(docker compose -f "$ISSUERD_DIR/examples/mcp-admin/docker-compose.yml" ps -q issuerd)
```

Install dependencies and run the acceptance in the same network namespace. The spec adds the
LibreChat callback to the disposable public client through the setup-only Admin API; it never
prints credentials, tokens, proofs, cookies, or private keys.

```bash
docker run --rm -v "$LIBRECHAT_DIR:/app" -v librechat-node-modules:/app/node_modules \
  -w /app node:24.22.1-bookworm npm install
docker run --rm --network "container:$issuerd_id" \
  -v "$LIBRECHAT_DIR:/app" -v librechat-node-modules:/app/node_modules \
  -w /app/packages/api -e ISSUERD_E2E=1 -e NODE_OPTIONS=--max-old-space-size=8192 \
  node:24.22.1-bookworm \
  npx jest src/mcp/__tests__/MCPConnectionFactory.issuerd.manual.spec.ts \
  --runInBand --coverage=false \
  --testPathIgnorePatterns=/node_modules/ --testPathIgnorePatterns=/dist/
```

Tear down the disposable stack without touching any public deployment:

```bash
docker compose -f "$ISSUERD_DIR/examples/mcp-admin/docker-compose.yml" down -v --remove-orphans
```

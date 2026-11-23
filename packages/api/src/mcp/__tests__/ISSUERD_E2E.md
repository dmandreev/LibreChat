# Real Issuerd DPoP/CIBA acceptance

`MCPConnectionFactory.issuerd.manual.spec.ts` and
`MCPManager.issuerd.manual.spec.ts` are skipped unless `ISSUERD_E2E=1`.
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

The manager acceptance additionally uses a disposable single-node MongoDB replica set and the
confidential client provisioned by the same setup. It exercises the full MCP manager path,
subject binding, fresh exact approval, one deletion, result reconciliation, consumed-request
rejection, changed-argument and unrelated-tool rejection, denial, wrong-user approval,
owner-only cancellation, and restoration of the ordinary DPoP token. Current Issuerd accepts
client credentials in the initiation form and Basic authentication at the token endpoint; the
adapter limits that per-request override to Issuerd rather than changing other providers.

```bash
docker run -d --name librechat-ciba-mongo --network "container:$issuerd_id" \
  mongo:7 --replSet rs0 --bind_ip_all
timeout 60 bash -c 'until docker exec librechat-ciba-mongo mongosh --quiet \
  --eval "try { rs.status().ok } catch (e) { rs.initiate().ok }"; do sleep 1; done'
docker exec librechat-ciba-mongo mongosh --quiet --eval \
  'for (let i = 0; i < 60; i++) { try { if (rs.status().myState === 1) { quit(0) } } catch (e) {}; sleep(1000) }; quit(1)'
docker run --rm --network "container:$issuerd_id" \
  -v "$LIBRECHAT_DIR:/app" -v librechat-node-modules:/app/node_modules \
  -w /app/packages/api -e ISSUERD_E2E=1 -e NODE_OPTIONS=--max-old-space-size=8192 \
  node:24.22.1-bookworm \
  npx jest src/mcp/__tests__/MCPManager.issuerd.manual.spec.ts \
  --runInBand --coverage=false --silent \
  --testPathIgnorePatterns=/node_modules/ --testPathIgnorePatterns=/dist/
```

Tear down only the disposable stack and database, without touching any public deployment:

```bash
docker rm -f librechat-ciba-mongo
docker compose -f "$ISSUERD_DIR/examples/mcp-admin/docker-compose.yml" down -v --remove-orphans
```

# App 11 CIBA integration verification

Verified on 2026-11-29 against both identity-provider integrations:

- **Issuerd:** FRP App 11 and public demo App 11 passed authorization denial,
  exact-operation approval/deletion, replay and wrong-user rejection,
  cancellation, explicit denial, restart reauthentication and backup restore.
  The latest public deployment also passed read-only interactive
  reauthentication and health checks.
- **Keycloak 26.7.4:** App 8 passed protocol and browser acceptance for RLS,
  DPoP, exact CIBA registration, native OIDC approval with `max_age=300`,
  `state` and `nonce`, and automatic return to the original conversation.

Both deployments ran the same LibreChat image
`sha256:2e18ea353f3a1bb336e1403e37ae40e76ee6fd824e671ca29dcee6d568f140b4`
with compiled bundle SHA-256
`c3109a458211b2092dde71f85ef6adca0881519406beae0252c42894372f63ca`.
Focused Jest suites, Python approval tests, typechecks and the full Docker build
also passed. These are integration and demo checks, not an OIDF certification.

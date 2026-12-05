# Building with AT Protocol Spaces

- Resolve the actor and the Space authority separately. Treat handles as
  display names and bind invitations and grants to verified DIDs and the exact
  Space. Test acceptance with a different DID and after membership withdrawal.
- Separate ordinary app consent from Space administration. Keep policy reads,
  member management, and each connector grant independently revocable. A
  browser cookie identifies a browser session and each MCP client gets its own
  refresh grant. Recheck current Space authorization before serving board data.
- Test the whole discovery and renewal chain. Verify public client metadata at
  its exact URL through the deployed proxy, then use a disposable identity to
  test the real connector past access-token expiry. Repeat the same board read
  after a restart, then confirm that withdrawal and connector revocation deny
  further access. Deployment smoke tests can check public discovery without
  credentials, while authenticated fixtures exercise authorization.

Run `cargo test --locked --bin crate-projects projects` for the disposable
authorization and restart fixtures. Run
`node --test tests/projects-policy-worker.mjs` for routing and grant storage.
These tests use synthetic upstream limits. Measure actual session limits on
each hosted PDS before promising a sign-in duration.

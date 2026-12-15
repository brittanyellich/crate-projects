# Agent membership against vlpds

Run the synthetic integration from a local clone containing the pinned vlpds
revision. Use the upstream checkout's supported Rust toolchain.

```sh
tests/vlpds/run-agent-membership.sh /path/to/vlpds --no-default-features
```

The runner archives the pinned revision into a temporary directory and adds
the planner adapter and one test to the upstream suite. This allows reuse of
vlpds's real account creation, PAR, consent, token exchange, and DPoP fixture.
Cargo may fetch dependencies to extend the scratch lockfile. The fixture runs
a disposable vlpds and PLC directory on loopback. It uses test-only transport
configuration for loopback and exercises the planner's credential verification
and signed sync. It does not need a hosted PDS, account, or grant.

The probe verifies an agent's exact writer URI and owner-synchronized value,
the issued grant scope, denied out-of-Space and out-of-collection writes, and an independently revoked OAuth session while
membership persists and a sibling grant can still write. It then establishes
a fresh agent grant before membership removal and checks that a fresh sync
credential is denied. Previously minted Space credentials have a separate
lifecycle. This test makes no claim about their immediate invalidation or
about federation across multiple PDS origins.

## Members on another PDS

```sh
tests/vlpds/run-cross-pds.sh /path/to/vlpds --no-default-features
```

Runs two vlpds servers (pinned to f6c464e, the version pds.crate.social reports at /xrpc/_health as of 2026-12-15) on one mock PLC directory: the Space owner on one
(standing in for pds.crate.social), a member on the other. It checks that the
member's PDS gets Space access from the owner's PDS, that the member's record
lands in its own repo on its own PDS, that the owner reads it through signed
sync, and that removal at the owner's PDS ends the member's access. Loopback
origins are pinned in the fixture, so the public-address guard is not used
here; it has unit tests.

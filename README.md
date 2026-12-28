# Countersign

Rotate API keys on a schedule, and revoke the old key only when the issuer's own usage meter proves nothing still uses it.

> Status: v0.1. Built and tested against fixtures and a fake cloud, not yet against live accounts. Try it on throwaway keys first; see [What isn't verified yet](#what-isnt-verified-yet).

## Why

Rotation tools rotate on a calendar and revoke on faith. Anything they weren't told about breaks when the old key dies, so most teams don't rotate at all, and a leaked key stays good for months. Leaked keys and long-lived tokens are among the main ways in for the current wave of agent-driven breaches.

Countersign revokes on proof:

- **Drain on the meter.** The old key is revoked only after the issuer's own per-key usage (spend and last-used time) stays flat for a quiet window.
- **A key that won't go quiet is a finding.** Something nobody listed still has a copy. The rotation holds, nothing breaks, and you get an alarm.
- **Census.** Every run lists the issuer's keys and flags any Countersign didn't mint.
- **Tripwire.** Optionally, the retired key is capped a cent above what it has already spent and watched. Any use means it was stolen: it's revoked and the live key is burned too.

The things that could turn it into a weapon are locked down too:

- The config is checked on every run against signatures from signet (hybrid Ed25519 + ML-DSA-65, two of three signers with a human required, under a policy pinned by root), so nobody can quietly add a destination that receives every new key.
- State and the audit log hold key ids and keyed fingerprints, never secret values.
- Every audit entry is hash-chained and signed, and once a day the log gets a post-quantum checkpoint over everything before it. Every run checks the whole log before it does anything.
- Each provider can only talk to its own hosts, over HTTPS, with no redirects.

## How a rotation goes

1. Mint a new key at the issuer.
2. Stage it: every consumer first, then the store, each read back to check it landed.
3. Reload (a Railway redeploy, say) and wait until each consumer is live and healthy, then run your smoke checks. With `prove_new_key`, also wait for the new key's own meter to show it's in use. A failure anywhere rolls back to the old key, and the new key is deleted only once every consumer reports healthy on the old one again.
4. Drain: watch the old key's meter until it's quiet.
5. Revoke the old key.

State is saved after every step, so a crash at any point resumes or rolls back cleanly on the next run.

## Providers in v0.1

- **Issuers:** OpenRouter (spend meter, tripwire), Supabase secret keys (no per-key meter, so a fixed grace period).
- **Store:** Infisical.
- **Consumers:** Railway service variables, GitHub Actions secrets (repository or environment), local files (a raw key file or one line of an env file), and trigger files for a workload that reloads itself from the store.
- **Checks:** any HTTPS URL that should answer with an expected status.

## Try it

```sh
cargo run -p countersign -- demo
```

Two simulated rotations against an in-memory world: one clean, and one where a forgotten `.env` still holds the old key.

To run it for real, follow [docs/install.md](docs/install.md): build, make the two host keys, encrypt your provider tokens with `systemd-creds`, sign the config, `countersign-admin check`, `countersign-admin init`, then enable the timer. [examples/config.toml](examples/config.toml) is a full, commented config.

## Commands

| Command | What it does |
|---|---|
| `check` | Read-only: can every provider be reached with the credentials given? |
| `init NAME [--key-id ID]` | Adopt the key that's live now (`--key-id` picks it if the issuer has several). |
| `tick` | One pass over every secret: rotate what's due, move drains along. The timer runs this every 15 minutes. |
| `rotate NAME` | Rotate now. |
| `burn NAME... \| --all` | Rotate now and revoke the old key as soon as the new one is live. |
| `status` | Where each secret stands. |
| `resolve NAME --revoke \| --drain \| --rolled-back` | Settle a held rotation once you've found the stray copy. |
| `audit verify [--pubkey HEX] [--pq-pubkey FILE]` | Check every entry's chain link and signature, and every checkpoint. |
| `keygen DIR`, `audit-pubkey` | Make the host keys; print the audit public keys to write down. |
| `signet-init` | Create signet's empty state, once, at install (through `countersign-admin`). |

Exit code 3 means a person needs to look: an alarm, a hold, or a rollback. The service's `OnFailure=` hands that to `countersign-alert`, which logs it at crit and runs your `/etc/countersign/alert-hook`.

## Tests

```sh
cargo test --workspace
```

101 tests:

- 48 in the engine: fingerprints, the signed audit chain and its checkpoints, and 34 whole rotations against a mock world, covering stray copies, tripwires, free-model traffic, slow and failed deploys, a rollback whose own reload fails, a reload that reports success but changes nothing, mint timeouts, crashes at every step, failed revokes and store drift.
- 33 provider tests against fixture responses, checking the requests each provider sends as well as how it reads the answers.
- 20 for the CLI: the config format; the old SSH signature code, kept for the legacy tests (including a signature made by `ssh-keygen`); and 11 whole runs of the real code against a fake cloud, from a clean rotation through OpenRouter, Infisical, Railway, GitHub and a file, to a tampered config and audit log, a config signed only by machines, a rollback of the config, a policy without a human, the legacy window, a swapped checkpoint key, and checkpoints that can't be removed, swapped or stripped once pinned.

Most assert that no request ever hit a dead key and no secret value reached disk.

## What isn't verified yet

- Railway's GraphQL shapes come from its docs and community schema dumps.
- Infisical's read of a previous secret version. Under the systemd timer every run is a new process, so any rollback after the first run of a rotation (a health check that fails later, a verify timeout) gets the old value this way. If the read doesn't work, or returns anything but the old key, the rotation holds with both keys alive instead of guessing.
- How quickly OpenRouter's meter and `last_used_at` move after a request. OpenRouter documents `last_used_at` as the most recent usage recorded, but not how soon it updates.

`countersign check` plus one rotation against throwaway accounts will settle all three.

Linux with systemd only for now. Config signatures come from signet (`Plainlock/postQ`, pinned by commit); see `docs/migration-signet.md` for hosts set up with SSH signatures.

## Layout

- `crates/countersign-core`: provider traits, the rotation engine, persisted state, the ledger, the signed audit log, and the mock world.
- `crates/countersign-providers`: the seven providers and the pinned HTTP layer.
- `crates/countersign-cli`: the `countersign` binary: config, signature check, commands and the demo.
- `packaging/`: systemd service and timer, and `countersign-admin` for running commands in the same sandbox.
- `docs/design.md`: the design, threat model, provider research and plan. `docs/install.md`: setup.

## License

Licensed under either of [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option.

Unless you say otherwise, any contribution you submit is dual licensed the same way, with no additional terms.

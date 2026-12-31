# Countersign: design

Status: v0.1 built, Nov 28, 2026. Engine, signed config, signed audit log, seven providers, the CLI and systemd units, with 95 tests. First live rotation run Nov 29, 2026 against Argus's OpenRouter key; see Known imperfections.

## The one idea: revoke on proof

Every rotation tool rotates on a calendar and revokes on faith. It mints a new key, pushes it where it was told to, waits some fixed time, and deletes the old key. If something it wasn't told about still holds the old key, that thing breaks. Fear of that outage is one of the big reasons teams don't rotate at all (GitGuardian found that more than 64% of secrets valid in 2022 were still valid in January 2026).

Countersign retires the old key only when the issuer's own records say nothing uses it any more. Trust the meter, not the calendar.

1. **Drain on the meter.** After every known consumer is on the new key and healthy, Countersign watches the old key's per-key usage counter at the issuer. The old key is revoked only after that counter stays flat for a quiet window (30 minutes by default).
2. **A key that won't go quiet is a finding.** If the old key keeps being used after every listed consumer moved off it, some copy exists that nobody wrote down: a laptop `.env`, a staging box, a CI fork. Countersign holds the rotation, keeps the old key alive so nothing breaks, and raises an alarm. Every rotation doubles as a sweep for scattered copies, which is exactly the sprawl ARTEX-style attackers harvest.
3. **Census.** Each run lists every key on the issuer account and alarms once on any key Countersign didn't mint. A key someone made by hand, or an attacker made after getting in, shows up within 15 minutes.
4. **Tripwire (optional).** After the drain, instead of deleting the old key, Countersign caps its spend near zero and watches it for a window (48 hours, say). A retired key has no legitimate users. Any use at all means it was stolen: Countersign revokes it and burns the live key too.

Everything else (scheduling, staging, rollback, audit) is what a careful rotation tool should do anyway. Those four are the reason to use this one.

## Why not just Infisical

Infisical already rotates about 30 providers, including OpenRouter and Supabase. Three gaps:

- Rotation is a paid feature (Pro, about $20 per identity per month billed annually). Secret syncs are on the free tier.
- Its rotation docs show no check that consumers picked up the new value and no look at old-key usage before revoking. Dual-phase rotation revokes the old key on the next cycle, on a timer.
- It doesn't look for keys it didn't create.

So Countersign complements Infisical rather than replacing it. Infisical stays the store of record (and its free syncs keep working). Countersign mints, stages, proves, and revokes. A small team that wants rotation without the Pro tier, and wants proof before revoke, gets both.

Vault's dynamic secrets beat rotation wherever the backend supports them (databases, cloud IAM), and Countersign shouldn't compete there. Only Infisical was compared closely; Doppler and Vault weren't checked at the same depth.

## What the threat research says

- **ARTEX vectors** (StepSecurity, Sophos): leaked client secrets in public repos, dev or default credentials on internet-facing staging that also work in prod, and long-lived tokens. StepSecurity traced one chain from a GitHub search to Azure Key Vault theft in about five minutes. Their advice: rotate anything ever committed or logged, use OIDC for CI, and put an expiry on every token. Sophos adds: review credential additions since September 2026. StepSecurity also reports backdoored "successor" Docker images.
- **Speed of abuse** (Unit 42, Oct 2023): AWS keys pushed to public GitHub were used within five minutes.
- **Scale** (GitGuardian, State of Secrets Sprawl 2026): 28.65 million new secrets on public GitHub in 2025, up 34%. Secrets for AI services up 81%. Commits made with AI coding assistants leaked at about twice the baseline rate.
- **Why rotation fails** (GitGuardian, "hidden challenges"): unknown dependencies, fear of downtime, the old credential staying valid, and rollback to old code that carries the old key.

Short-lived keys shrink the window. They don't close it: a key valid for 12 hours is still valid for 12 hours. That's why burn mode and leak triggers matter as much as the schedule.

## How a rotation runs

A systemd timer runs `countersign tick` every 15 minutes. Each run does a census, starts a rotation if one is due, and pushes any in-flight rotation as far as it can go without waiting. Then it exits.

1. **Mint** a new key at the issuer, labelled `countersign/<secret>/g<generation>`.
2. **Stage**: write the new value to every sink (Railway, GitHub Actions, a file), then to the store (Infisical) last. After each write, read it back and compare fingerprints where the platform allows it.
3. **Reload** each consumer (redeploy, restart).
4. **Verify.** Each consumer reports healthy, pending or unhealthy. A Railway redeploy is pending while it builds, so a slow build is waited for across runs rather than rolled back; anything still pending after `verify_timeout` (20 minutes) rolls back. Once nothing is pending, the smoke checks (`[[check]]` URLs) run against the app itself. With `prove_new_key` on, the new key's own meter must then show a first use, so a reload that reports success while the workload still runs on the old key rolls back inside `verify_timeout` instead of stalling the drain until `max_drain`. From here the new value is dropped from memory.
5. **Drain**: watch the old key's usage meter until it's flat for the quiet window. The meter is a counter plus a last-used time: OpenRouter's counter is spend, which free models don't move, so `last_used_at` catches those. Issuers with no meter get a blind grace period instead, and the audit log says so.
6. **Tripwire** (optional): cap the old key near zero and watch it.
7. **Revoke** the old key. The audit entry records which proof justified it.

**Rollback.** Any failure before the drain rolls back: the old value goes back to every consumer that was written, then consumers are reloaded if they had been. A rollback with no reload deletes the new key at once. A rollback that reloaded waits (phase `rolling_back`) until every reloaded consumer reports healthy again, because until then it may still be running on the new key; only then is the new key deleted. A consumer that reports unhealthy, or is still pending after `verify_timeout`, holds the rotation with both keys alive. Every write, the store's included, lands before any reload, so a workload that reloads from the store finds the old value there. The old value comes from memory, or from the store, which still holds it because the store is written last (or holds it as its previous version). A write that was refused (403) is known not to have landed and isn't restored. A write that timed out may have landed, so it is restored. If any restore fails, Countersign holds with both keys alive rather than guess.

**Crashes.** State is saved after every step, and the audit log with it. The new value is never written to disk. Just before a mint, state records the label it's about to use; if the run dies before the key is recorded (or the mint call timed out but went through), the next run finds that key by its label and deletes it, since it was never delivered anywhere. If a run dies mid-staging, the next run can't finish staging, so it restores every consumer that can't show it still holds the old key, deletes the new key, and retries after the backoff. A crash during the drain resumes from state alone, because draining needs only key ids. A revoke that fails is retried every run until it lands.

**Drift.** Before starting, Countersign checks the store still holds the key it thinks is current. If someone changed it by hand, it refuses to start and mints nothing.

**Burn.** `countersign burn <name>` rotates now and revokes the old key as soon as the new one is verified, skipping the drain. `burn --all` does every secret in priority order. A fired tripwire burns the live key in the same run. (`--hard`, revoking before staging for a confirmed leak, is planned for v0.2.)

### Default policy

| Setting | Default | Meaning |
|---|---|---|
| every | 12h | Time between rotations |
| quiet | 30m | How long the old key's meter must stay flat |
| max_drain | 6h | Hold and alarm if it hasn't gone quiet by then |
| blind_grace | 2h | Wait before revoking when the issuer has no meter |
| tripwire | off | Cap and watch the retired key for this long |
| retry | 30m | Backoff after a rollback |
| verify_timeout | 20m | Roll back if deploys aren't live and healthy by then |
| prove_new_key | off | Also wait for the new key's first use at the issuer before draining. Metered issuers only. |

### Config

`examples/config.toml` is a full, commented example; a test parses it so it can't drift. In short: one `[secret.NAME]` table per key, with an `issuer`, a `store`, one or more `[[consumer]]` tables and optional `[[check]]` URLs. Credential fields name files in the credentials directory and never hold values; a field that looks like a pasted key is refused.

## Providers

Issuers mint and revoke. Consumers hold values. The store is the one consumer that also remembers values, so it is the source for rollback.

### Issuers

| Issuer | Mint by API | Per-key usage meter | Cap | Revoke | Notes |
|---|---|---|---|---|---|
| OpenRouter | Yes | Spend plus last-used time | Yes (spend limit) | Yes | The best fit. Management keys are made on the dashboard only. The tripwire caps a retired key one cent above its lifetime spend, so a thief's first call succeeds and shows on the meter. Meter lag, and whether a refused call moves `last_used_at`, are unverified. |
| Supabase secret keys | Yes | No | No | Yes, irreversible | Several keys can coexist. Blind grace only. |
| xAI | Yes | Unverified | Disable, expiry | Yes | Has its own rotate endpoint. |
| Anthropic | No, Console only | Unverified | Set inactive | Archive | Minting needs a human; Countersign can still stage, drain and retire. |
| Google API keys | Yes | Unverified | No | Soft delete (can be undone for 30 days) | Whether AI Studio Gemini keys are covered is unverified. |
| Neon | Password reset | No | No | n/a | One password per role, so rotate between two roles. |

### Consumers

| Consumer | Write | Read back | Reload | Notes |
|---|---|---|---|---|
| Infisical (store) | Yes | Yes | n/a | Version history gives the previous value for rollback (asking for a version by number is unverified; if it doesn't work, rollback after a crash holds instead of guessing). A write sent to an approval policy counts as refused. |
| Railway | Yes | Yes | Redeploy the current deployment | Writes skip deploys; reload redeploys once; health follows that deployment until it's live. Needs a healthcheck for zero downtime. The GraphQL shapes are from the docs and community schema dumps, unverified against a live project. Sealed variables likely can't be read back (unverified). |
| GitHub Actions secrets | Yes (sealed box) | No | Next workflow run | Write-only by design. |
| Local file | Yes | Yes | None; use a systemd path unit | A whole file or one `VAR=value` line in an env file. Atomic write, mode 0600. Values that could break out of an env line are refused. |
| Trigger file | Nothing to write | No | Drop a request file | For a workload that loads its key from the store when it restarts. A host unit sees `request`, restarts the workload and writes `<id> ok` or `<id> fail <why>` to `done`; only an id at or after the reload counts. Never follows a symlink; reads `done` with a 4 KB cap. Keep both files out of every container mount, since whatever can write `done` can claim success, and pair it with `prove_new_key`. |
| Vercel | Later | Unverified | Redeploy | v0.2. |

## The tool's own threat model

Countersign can mint keys for every service it manages, which makes it the best single target on the machine. The design assumes attackers will go for it.

- **No listener.** A one-shot process started by a timer. There is no port to scan.
- **Root credentials sealed to the TPM** with systemd-creds (`LoadCredentialEncrypted=`). They decrypt only on that host, only for that unit. A copied disk is useless.
- **Process hardening.** systemd sandboxing (dynamic user, no new privileges, read-only system, no capabilities, a system call filter, restricted address families) and `MemorySwapMax=0` so keys never reach swap. In process: secret types that zero themselves on drop, HTTP bodies zeroed too, the process marked non-dumpable, core dumps off, umask 077. No `mlockall`: with systemd's default memory-lock limit it can make later allocations fail mid-rotation, which is worse than the swap it prevents.
- **No secret values at rest.** State and audit hold key ids and keyed fingerprints (HMAC-SHA256, truncated to 128 bits, prefix `hm1:`). Stealing them gets you nothing to replay.
- **Egress pinning.** Each provider gets its own transport that refuses any host but its own, over HTTPS only. Redirects are never followed, proxies from the environment are ignored, and errors keep only a status and a short message, never a response body.
- **Signed config.** Every run checks `config.toml.signet` with signet (Plainlock/postQ, pinned by exact commit) before reading a byte of the config: hybrid Ed25519 + ML-DSA-65 signatures (RFC 10073 composite), k of n under a policy root pins in `/etc/signet/countersign`, namespace `countersign`, payload type `config`, subject `config`. Countersign refuses a policy that doesn't require a human signer, a threshold of at least 2 and distinct hosts for `config`, and signet refuses an older or reused generation. Without this, an attacker who can edit one file adds a consumer that receives every new key forever. Consumer destinations are typed (a Railway service, an Infisical path), never arbitrary URLs. Until December 2026 this was an OpenSSH `ssh-keygen -Y sign` check; for the move, signet's legacy path accepts the old `config.toml.sig` only for the exact file the pinned policy lists, only until the policy's end date, and never once a signet envelope has been accepted (`docs/migration-signet.md`).
- **Tamper-evident audit.** Each entry hashes the one before it and is signed with an ed25519 key sealed with systemd-creds. State records the last entry's hash, so cutting entries off the end is caught too. Once a day the log gets a checkpoint entry signed with a second, post-quantum key (signet's ML-DSA-65 + Ed25519 composite) over the hash of the entry before it, so over the whole log up to there (see "Audit log signatures" below). Every run checks every signature and every checkpoint before it does anything, and prints each new entry's hash to the journal, which keeps a copy off the state disk. `audit verify --pubkey --pq-pubkey` checks the log against the public keys you wrote down at setup, which also catches a log re-signed with new keys.
- **Supply chain.** Synchronous HTTP (ureq with rustls), no async runtime, few dependencies. signet brings aws-lc-rs (AWS's FIPS-validated C library, for ML-DSA) and so needs a C compiler to build (it built here on Linux x86_64 without CMake); that is the one heavy dependency, chosen because ML-DSA shouldn't be hand-rolled or taken from an unaudited crate (postQ's `docs/design.md` has the reasoning). cargo-deny in CI and signed releases come with publishing. No Docker image as the main distribution, given ARTEX's backdoored image.

Not defended: root on the runner host during a run, or a compromised issuer account. The census and tripwire make the second visible; nothing local fixes it.

## Audit log signatures: per entry or by checkpoint

The audit key signs every entry with Ed25519. Ed25519 will fall to a large
quantum computer, so a log kept for years could one day be rewritten and
re-signed by someone who forges Ed25519. Two ways to close that were
weighed, both built from existing pieces (signet's RFC 10073 composite, no
new construction):

1. **A composite signature on every entry.** Each entry would carry a
   3,373-byte signature (about 4.5 KB in base64) where it now carries 64
   bytes. Every run loads and checks the whole log, so the log and every
   run's work grow with it, and the entry format changes for every reader.
2. **Ed25519 on every entry, plus a periodic composite checkpoint.** A
   `checkpoint` entry, signed with a separate composite key, covers the hash
   of the entry before it. Each hash commits to everything earlier (SHA-256
   is fine against quantum attacks at this size), so one checkpoint protects
   the whole log up to that point. Entries keep their format and size.

**Chosen: 2, once a day** (`CHECKPOINT_EVERY`, 24 hours; a run adds one when
the last is at least a day old and there are entries since). What it buys
and what it doesn't:

- A checkpoint you recorded off the host proves everything before it.
  Each checkpoint's line goes to the journal (`audit #SEQ HASH audit
  checkpoint`); `audit verify --expect-checkpoint SEQ:HASH` checks the log
  against one you wrote down, so a log rewritten before it fails even if
  the rewriter could forge Ed25519 and stripped every checkpoint.
- On the host, the checks are weaker, and the reason is plain: the host
  signs a new checkpoint over whatever log it is shown. With the key pinned
  (below), it refuses a log with more than 256 entries after its last
  checkpoint (or with none); a checkpoint is added once a day, or sooner
  after 128 entries, so a real log never gets near that. That stops only a
  forger who keeps the log long. An Ed25519 forger can still replace the
  whole log with one of 256 entries or fewer, or rewrite up to 256 entries
  after the last real checkpoint, fix the state's head, and get the next
  checkpoint signed over the forgery. Only the line you recorded off the
  host is proof. `audit checkpoint-now SEQ:HASH` adopts a log that
  predates checkpoints: once, only for a log with no checkpoint, and only
  when you give the head the journal recorded.
- The checkpoint key is its own credential (`audit-pq-key`), sealed like the
  others, so the Ed25519 key alone can't make a checkpoint. Pin its
  fingerprint in the signed config (`settings.audit_checkpoint_key`): then
  a missing or different credential stops every run, so someone with the
  host can't quietly turn checkpoints off or swap the key. Without the pin,
  deleting the credential turns checkpoints off and only `check` says so.
- A checkpoint's signature covers its own position (its sequence number)
  and the previous hash, so it can't be moved to another log or place.
- Both keys sit on the same host, so a root compromise of the host can sign
  anything with either key, as before. Checkpoints are about the future
  forger, not about the host.
- Without the credential (and no pin), Countersign runs as before with no
  checkpoints, and `check` and `audit verify` say so.

## Runner

The runner host runs a systemd timer every 15 minutes. GitHub Actions isn't the primary runner for two reasons: scheduled workflows in public repos are switched off after 60 days without activity, so rotation would stop silently, and GitHub secrets are themselves what ARTEX goes after. If the host is off, keys simply stop rotating. Nothing breaks, and the next run catches up.

## Leak triggers

Countersign polls GitHub's secret scanning alerts (no inbound webhook, so still no listener). When an alert's secret matches a managed key's fingerprint, it burns that exact secret. Private repos need GitHub's paid Secret Protection for these alerts.

## Better options than rotating

Rotation is the fallback for keys that have to be long-lived. Where a better pattern exists, use it.

- **GitHub:** use GitHub App installation tokens (they expire after an hour) instead of personal access tokens. There's no documented API to create fine-grained PATs, so they can't be rotated cleanly anyway. Countersign can broker App tokens in v0.2.
- **CI:** use OIDC federation to cloud providers instead of stored keys.
- **Apps:** fetch secrets at runtime instead of baking them into env vars. Then a rotation needs no redeploy. A small client crate is planned for v0.3.

## Rust or Go

Recommendation: **Rust**.

- The tool holds every key, so memory hygiene matters more than usual. Rust drops and zeroes secrets deterministically. Go's `runtime/secret` (Go 1.26) is behind a GOEXPERIMENT flag, Linux amd64/arm64 only, doesn't cover globals or new goroutines, and erases heap memory only after the garbage collector notices.
- The provider APIs are plain REST. Go's SDK advantage is small here.

What Go would buy: a bigger pool of security-tooling contributors (Vault, Infisical's CLI, external-secrets, Gitleaks and TruffleHog are all Go), and faster builds. ARTEX being written in Go isn't a reason either way. To get contributors anyway, v0.3 adds an exec-plugin protocol (JSON over stdin) so a provider can be written in any language. Plugins are treated as trusted code.

## Known imperfections

These are documented rather than engineered away.

- Issuers with no usage meter get blind revocation. A forgotten copy there is found only when it breaks.
- One runner. If the runner host is down, rotation pauses. Optional provider-side expiry would force the issue but is off by default because it turns a paused runner into an outage.
- TPM sealing ties the root credentials to one machine. Disaster recovery needs a written runbook (re-seal on new hardware from the issuers' dashboards).
- Every rotation redeploys consumers that read env vars. Runtime fetch removes this.
- `init` must adopt each existing key. If the issuer can't say which key id matches the stored value, `init` asks.
- Several secrets on one issuer account share a list of known keys, so the census doesn't flag each other's. If the issuer lists the management key itself, add it to `ignore_keys`.
- Run live once (Nov 29, 2026: Argus's OpenRouter key, Infisical, a trigger consumer). Railway's GraphQL shapes and Infisical's reads by version number are still checked against fixtures only. Under the systemd timer every run is a new process, so a rollback in any run after the first gets the old value from Infisical's version history; if that read fails or returns anything but the old key, the rotation holds rather than guess.
- The drain is only as good as the meter's resolution. OpenRouter moves `usage` on spend and `last_used_at` on use; it doesn't document how soon `last_used_at` updates. A copy that calls less often than `quiet`, or whose calls show up later than `quiet`, looks like silence and gets revoked. Set `quiet` above the longest gap you expect between legitimate calls, and use the tripwire where a revoke that surprises someone matters.
- The census alarms once per key it didn't mint. On a shared account the first run raises one alarm per existing key, which can bury a real one. Give the secret its own OpenRouter workspace (`workspace_id`), or list the known keys in `ignore_keys`.
- A hold alerts once, on the run that holds. Later runs exit 0 while it stays held; `status` exits 3.
- A minted OpenRouter key gets `limit_usd` as a lifetime total unless `limit_reset` is set. Match it to the key you adopt.
- The host is the trust boundary. Anyone who becomes root there (or a user in the `docker` group, which amounts to root) can read the credential store's plaintext at run time or swap the binary. The signed config and the sandbox stop a config edit and a compromised workload; they don't stop a compromised host.
- Linux and systemd only. macOS would need a launchd job.
- Config signatures need the policy's signers on separate machines. If two automatic signers share this host, they count once (signet counts distinct hosts), so a host compromise still can't sign a config without the human. Hardware-held signing keys are not supported by signet yet.
- During the legacy window, the one listed config is protected by root's pin of a policy naming its exact hash plus one classical Ed25519 signature: not post-quantum. The window closes on its end date, or as soon as a signet-signed config is accepted.
- signet's state is in `/var/lib/countersign/signet`. Deleting it stops every run (a missing state is never a fresh start). Recovering resets rollback protection: after `countersign-admin signet-init`, the first envelope accepted sets the baseline, so an older signed config placed first would be accepted. So: take `[legacy_sshsig]` out of the policy first, put the newly signed config (a generation above any you signed before) in place before the first run, and check that `check` reports that generation. postQ's `docs/ceremony.md` has the rest.
- `--signet-state` and `--subject` on the command line point at another state or subject, which starts the generation records over. Only root can set them (in the unit or through `countersign-admin`); `check` prints which are in use.
- `--insecure-unsigned-config` is refused on any host with a signet trust directory or state, so it can't be used to drop back to an unsigned config by deleting signature files.
- The audit log has at most a day of entries after its last checkpoint.

## Phases

- **v0.1 (built):** engine, signed config, signed audit, OpenRouter and Supabase issuers, Infisical, Railway, GitHub Actions, local file and trigger file consumers, smoke checks, systemd units, docs, fixture tests for every provider and whole runs against a fake cloud.
- **v0.2:** xAI, Google, Neon (alternating roles), Vercel, GitHub App token broker, leak triggers, `burn --hard`, hardware-held signing keys (in signet), launchd.
- **v0.3:** exec plugins, a runtime-fetch client crate.

## v0.1 status

- Three crates: `countersign-core` (engine, state, ledger, signed audit log, mock world), `countersign-providers` (the seven providers and the pinned HTTP layer) and `countersign` (config, signature check, commands, demo).
- 95 tests pass, clippy clean:
  - 34 engine rotations against the mock world, including slow and never-finishing deploys, rollbacks that wait for the old key to be back before deleting the new one, a rollback whose own reload fails, a workload that reloads from the store, a reload that reports success but changes nothing, free-model traffic, mint timeouts, crashes at every step, failed revokes, holds resolved by hand and store drift.
  - 33 provider tests against fixture responses and the local filesystem, each checking the requests it sends as well as how it reads the answers.
  - 7 whole runs of the real CLI code against a fake cloud: a clean rotation through OpenRouter, Infisical, Railway, GitHub and a file; a crashed deploy that rolls back; a stray copy that holds; a burn; a hand-made key the census catches; a tampered config and a tampered audit log; and a `check` that writes nothing. Each asserts that no request hit a dead key and no secret reached disk.
  - 21 unit tests for fingerprints, the signed audit chain, the config format and the signature check (one against a signature made by `ssh-keygen`).
- Commands: `check`, `init`, `tick`, `rotate`, `burn`, `status`, `resolve`, `audit verify`, `audit-pubkey`, `keygen`, `signet-init`, `demo`.
- December 2026: the config check moved to signet and the audit log gained daily composite checkpoints. 101 tests pass (20 for the CLI, 48 in the engine, 33 for providers), including 4 whole runs for signet: the legacy window, a policy without a human, a swapped checkpoint key, and a pinned checkpoint key that can't be removed, swapped or stripped.

## Sources

- StepSecurity, ARTEX AI pentesting tool and leaked secrets: https://www.stepsecurity.io/blog/artex-ai-pentesting-tool-attackers-leaked-secrets
- Sophos, ARTEX attackers apply agentic AI: https://www.sophos.com/en-us/blog/artex-attackers-apply-agentic-ai
- Unit 42, exposed IAM keys and cryptojacking: https://unit42.paloaltonetworks.com/malicious-operations-of-exposed-iam-keys-cryptojacking
- GitGuardian, State of Secrets Sprawl 2026: https://blog.gitguardian.com/the-state-of-secrets-sprawl-2026/
- GitGuardian, the hidden challenges of automating secrets rotation: https://blog.gitguardian.com/the-hidden-challenges-of-automating-secrets-rotation/
- Infisical, secret rotation overview: https://infisical.com/docs/documentation/platform/secret-rotation/overview
- Infisical, OpenRouter rotation: https://infisical.com/docs/documentation/platform/secret-rotation/openrouter-api-key
- Infisical pricing: https://infisical.com/pricing
- OpenRouter, management API keys: https://openrouter.ai/docs/guides/overview/auth/management-api-keys
- OpenRouter, API key rotation: https://openrouter.ai/docs/guides/guides/api-key-rotation
- Supabase, API keys: https://supabase.com/docs/guides/api/api-keys
- Supabase, rotating leaked API keys: https://supabase.com/docs/guides/security/rotate-leaked-api-keys
- xAI, management API: https://docs.x.ai/developers/rest-api-reference/management
- Anthropic, Admin API keys: https://platform.claude.com/docs/en/manage-claude/admin-api-keys.md
- Google Cloud, creating and managing API keys: https://docs.cloud.google.com/api-keys/docs/create-manage-api-keys
- Railway, managing variables through the API: https://docs.railway.com/integrations/api/manage-variables
- Railway, managing deployments through the API: https://docs.railway.com/integrations/api/manage-deployments
- GitHub, Actions secrets REST API: https://docs.github.com/en/rest/actions/secrets
- GitHub, generating an installation access token: https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-an-installation-access-token-for-a-github-app
- GitHub, secret scanning REST API: https://docs.github.com/en/rest/secret-scanning/secret-scanning
- GitHub, disabling and enabling workflows: https://docs.github.com/en/actions/how-tos/manage-workflow-runs/disable-and-enable-workflows
- Go, runtime/secret: https://pkg.go.dev/runtime/secret
- systemd-creds: https://www.freedesktop.org/software/systemd/man/255/systemd-creds.html

# Review of the signet migration (round 1)

Reviewer: a fresh context that didn't write the change, given the diff
(`main..16e7d43`), the repository, and signet's format and threat model. It
ran the tests and clippy and wrote nothing.

Verdict, as given: no path parses or uses a config without a passing
signature; legacy acceptance is limited to the listed bytes before the end
date and closes for good once an envelope is accepted. The real gap was the
audit checkpoints: they could be stripped, and the host would then sign a
fresh checkpoint over the forged log.

| # | Severity | Finding | What was done |
|---|---|---|---|
| 1 | Medium | Checkpoints could be stripped; the host then signs over the forgery | With the key pinned, a log with more than 256 entries after its last checkpoint (or none) is refused; `audit checkpoint-now` adopts an old log on purpose; `audit verify --expect-checkpoint SEQ:HASH` checks against a line recorded off the host and fails on zero checkpoints; design.md says plainly what the host can and can't prove |
| 2 | Medium | Deleting the credential silently turned checkpoints off | `settings.audit_checkpoint_key` pins the fingerprint in the signed config; missing or different key stops every run; `try_exists`, errors fatal |
| 3 | Medium | Migration took the legacy hash and SSH key from the host it protects | Hash and SSH signature checked on the signing machine against an off-host `allowed_signers`; the host's hash only compared |
| 4 | Low | `--insecure-unsigned-config` could drop a signet host back to unsigned | Refused when the trust directory or signet state exists |
| 5 | Low | Any metadata error counted as "no envelope"; lossy path building | Only NotFound counts as absent; paths built with `OsString::push` |
| 6 | Low | Documented verify read `~` inside a sandbox that can't, using an on-host key | `--pq-pubkey -` reads stdin; runbook pipes the off-host copy |
| 7 | Low | Migration overwrote the operator's unit | Diff and add the one line by hand |
| 8 | Low | `keygen` chmodded whatever directory the path named | Created with mode 0700; an existing path must be a directory we own, not a symlink |
| 9 | Info | `--signet-state` / `--subject` restart rollback tracking | `check` prints them; written down as a limit |
| 10 | Info | State reset recovery reopens rollback and the legacy window | Recovery steps written in design.md |

## Round 2 (fresh context, commit 9526952)

Findings 2, 3, 5, 6, 7, 9 and 10 held. New points and what was done:

- `checkpoint-now` could be pointed at a rewritten log, and the error
  message suggested it. It now refuses a log that has any checkpoint, needs
  the head as the journal recorded it (`SEQ:HASH`), and the error message
  only suggests it for a log with no checkpoints.
- A burst of entries (a leaked admin token minting hundreds of keys, each
  an alarm) could exceed the limit and lock the host out. A checkpoint is
  now also added after 128 entries, whatever the time.
- `--expect-checkpoint` was skipped when no checkpoint key was available.
  It now runs first, on the chain alone. Comparison is case-insensitive;
  repeated flags are refused.
- The insecure flag could be combined with moved trust paths; refused now,
  and existence checks don't follow symlinks.
- design.md overstated the on-host check; reworded: only the off-host line
  is proof.
- Left as is (low): `keygen` has a small window between checking its
  directory and setting its mode, which needs write access to the parent.

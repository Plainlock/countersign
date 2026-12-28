# Installing Countersign

Countersign runs as a systemd timer on one Linux host you trust. Every 15
minutes it runs `countersign tick`, which rotates whatever is due and moves
in-flight rotations along.

Set it up against **throwaway accounts first**: a test OpenRouter
workspace, a test Infisical project, a test Railway service and a scratch
GitHub repo. Run `check`, then a few rotations, and only then point it at
production.

## 1. Build and install

```sh
cargo build --release
sudo install -m 0755 target/release/countersign /usr/local/bin/
sudo install -m 0755 packaging/countersign-admin /usr/local/bin/
sudo install -m 0644 packaging/systemd/countersign{,-alert}.service packaging/systemd/countersign.timer /etc/systemd/system/
sudo install -D -m 0755 packaging/countersign-alert /usr/local/libexec/countersign-alert
```

## 2. Host keys

Three keys stay on this host and never leave it: one keys the fingerprints
in state and the audit log, one signs every audit entry (Ed25519), and one
signs the log's daily checkpoint (signet: ML-DSA-65 + Ed25519).

```sh
sudo countersign keygen /root/cs-keys
```

Write down the audit public key it prints, and copy
`/root/cs-keys/audit-pq-key.pub` (public) somewhere off this host. They're
how you'll know later that nobody rewrote the log.

Encrypt both into systemd's credential store (bound to the TPM when the
host has one), then delete the plaintext:

```sh
for k in fingerprint-key audit-key audit-pq-key; do
  sudo systemd-creds encrypt --name=$k /root/cs-keys/$k /etc/credstore.encrypted/$k
done
sudo sh -c 'shred -u /root/cs-keys/* && rmdir /root/cs-keys'
```

The `sh -c` matters: a plain `sudo shred -u /root/cs-keys/*` expands the
glob as you, who can't read `/root`, so shred gets a literal `*` and the
plaintext keys stay on disk. Check with `sudo ls /root/cs-keys` (it should
be gone).

## 3. Provider credentials

One file per credential, named as the config names it. Give each the
least it needs:

- **OpenRouter**: a provisioning (management) key. It can create and
  delete keys but can't run inference.
- **Infisical**: a machine identity with universal auth, allowed to read
  and update the one secret path.
- **Railway**: a project token for the one project.
- **GitHub**: a fine-grained token for the one repo with Secrets: read and
  write.
- **Supabase**: a fine-grained token that can manage API keys.

Never put a value on a command line: it lands in shell history and in
`ps` for anyone on the host. Read it at a hidden prompt and pipe it, as
here (bash; `printf` is a builtin, so the value never becomes a process
argument):

```sh
sudo -v   # so sudo doesn't prompt mid-pipe
read -rs -p 'railway-token: ' v; echo
printf %s "$v" | sudo systemd-creds encrypt --name=railway-token - /etc/credstore.encrypted/railway-token
unset v
```

Add a `LoadCredentialEncrypted=` line to `countersign.service` for each.

## 4. Config, signed

The config is signed with signet: hybrid Ed25519 + ML-DSA-65 signatures,
two of three signers on different machines with a human among them, under
a policy that root pins on this host. The `signet` tool, the key steps and
the policy layout are in the postQ repository (`docs/ceremony.md`);
Countersign uses namespace `countersign`, payload type `config` and subject
`config`.

1. Build `signet` at the commit Countersign pins (see `Cargo.toml`) and
   install it to `/usr/local/bin/signet`.
2. Keys and the policy: follow postQ's `docs/ceremony.md` steps 1 to 4.
   The policy's `[[payload]] type = "config"` must have
   `require_roles = ["human"]` and a threshold of at least 2, and must not
   set `allow_same_host`; Countersign refuses any other.
3. Trust directory, as root: `/etc/signet/countersign/policies/1.toml` and
   `/etc/signet/countersign/policy.pin`, all root-owned and not group- or
   world-writable. Take the pin line from the signing machine, not from
   this host, and check that this host computes the same line:

   ```sh
   read -r -p "pin line from the signing machine: " PIN
   ```

   ```sh
   [ -n "$PIN" ] && [ "$(signet policy check /etc/signet/countersign/policies/1.toml | sed -n 's/^pin line: //p')" = "$PIN" ] \
     && printf '%s\n' "$PIN" | sudo tee /etc/signet/countersign/policy.pin \
     || echo "MISMATCH: stop here"
   ```

4. signet's state, once, as the service's user:

   ```sh
   sudo countersign-admin signet-init
   ```

5. Sign `config.toml` (copy `examples/config.toml` and fill in your ids):

   ```sh
   signet sign --policy 1.toml --key KEY --signer ID --payload config.toml \
     --type config --subject config --generation 1
   ```

   Each further signer adds to the same `config.toml.signet` with
   `--envelope config.toml.signet`. After every edit, sign again with a
   higher `--generation`: an older or reused one is refused.
6. Install both files:

   ```sh
   sudo install -d -m 0755 /etc/countersign
   sudo install -m 0644 config.toml config.toml.signet /etc/countersign/
   ```

Every run checks the envelope against the pinned policy before it reads a
byte of the config. Someone who gets write access to `/etc/countersign`
can't point your keys somewhere else without the human's key and a second
signer's.

## 5. Check, adopt, start

```sh
sudo countersign-admin check                 # read-only: reaches every provider
sudo countersign-admin init openrouter-myapp  # adopt the key that's live today
sudo systemctl enable --now countersign.timer
```

`init` finds which issuer key is live by asking the issuer. If it can't
tell, give it the id from the dashboard: `init openrouter-myapp --key-id
HASH`.

The first rotation runs one `every` after `init`. To watch one now:

```sh
sudo countersign-admin rotate openrouter-myapp
journalctl -u countersign -f
```

## A workload that reloads from the store

A `trigger` consumer is for a workload that loads its key from Infisical
when it restarts, such as a docker compose stack. Countersign drops a
request file, a unit on the host restarts the workload and writes
`<id> ok` (or `<id> fail <why>`) to a done file, echoing the id from the
request.

The timer runs with `ProtectHome=yes` as a dynamic user, so share a
directory outside `/home` through a group:

```sh
sudo groupadd --system myapp-rotation
sudo usermod -aG myapp-rotation you          # the user whose unit restarts the workload
sudo install -d -o root -g myapp-rotation -m 2770 /var/lib/myapp-rotation
```

Then uncomment `SupplementaryGroups=myapp-rotation` and
`ReadWritePaths=/var/lib/myapp-rotation` in `countersign.service`, and
write the done file group-readable (mode 0640). Keep the directory out of
every container mount, since whatever can write the done file can claim a
reload went well, and set `prove_new_key = true` so the issuer's own meter
has the last word. Log out and back in once so your session picks up the
new group.

## Day to day

```sh
sudo countersign-admin status
sudo countersign-admin audit verify --pubkey <the key you wrote down>
```

Exit code 3 means a person needs to look. The service's `OnFailure=` runs
`countersign-alert`, which logs the run's last lines at crit and pipes
them to `/etc/countersign/alert-hook` if it exists (owned by root, not
writable by anyone else, or it's skipped). Make that hook reach you: a
chat post, a mail, a pager. Without one, a hold only reaches the journal.
Try it before you rely on it:

```sh
sudo systemctl start countersign-alert.service
```

- **Held: something unlisted has a copy.** The old key is still being used
  after every listed consumer moved off it. Find the copy and add it to the
  config, then `resolve SECRET --drain` to watch the meter again. Or cut it
  off with `resolve SECRET --revoke`.
- **Foreign key.** The issuer lists a key Countersign didn't mint. If you
  didn't make it, someone with your management access did.
- **Tripwire fired.** A retired key was used. It's revoked, and the live
  key was burned in the same run.
- **Leak.** `countersign-admin burn SECRET` (or `--all`) rotates now and
  revokes the old key as soon as the new one is live, without waiting for
  the drain.

## Not covered yet

- macOS (launchd) and Windows.
- Railway's GraphQL shapes and Infisical's old-version reads are taken from
  their docs and checked only against fixtures. `check` and a rotation
  against a throwaway project are the real test.

# Moving a host from SSH signatures to signet

For a host already running Countersign with `config.toml.sig` and
`allowed_signers`. Nothing here rotates a key or touches a provider. Keep the
timer stopped until the last step.

What changes: the config is checked with signet instead of `ssh-keygen`
signatures, and the audit log gets a daily post-quantum checkpoint. The old
`config.toml.sig` keeps working for the one config file you list, until a
date you choose, so the host keeps running while the new signatures are set
up.

## 1. Build and install

```sh
cd ~/countersign && git pull && git log -1 --oneline
cargo test --workspace -q 2>&1 | grep -E '^test result|FAILED' | head
cargo build --release --locked
sudo install -m 0755 target/release/countersign /usr/local/bin/
sudo install -m 0644 packaging/systemd/countersign.service /etc/systemd/system/
```

Run the tests before the release build: a test build turns on test-only
code, and the release profile refuses to compile it.

Build `signet` at the commit `Cargo.toml` pins (postQ repository) and
install it as `/usr/local/bin/signet`, here and on the signing machine.

## 2. The checkpoint key

```sh
sudo countersign keygen --pq-only /root/cs-keys
sudo systemd-creds encrypt --name=audit-pq-key /root/cs-keys/audit-pq-key /etc/credstore.encrypted/audit-pq-key
sudo cp /root/cs-keys/audit-pq-key.pub ~/audit-pq-key.pub
sudo sh -c 'shred -u /root/cs-keys/audit-pq-key && rm /root/cs-keys/audit-pq-key.pub && rmdir /root/cs-keys'
```

Copy `~/audit-pq-key.pub` off this host. The new unit file already loads the
credential.

## 3. Policy with a legacy window

Make the signet keys and the policy as postQ's `docs/ceremony.md` describes
(steps 1 to 4), with payload type `config`. Add a legacy section that lists
the config file installed today, exactly:

```sh
sha512sum /etc/countersign/config.toml
cat /etc/countersign/allowed_signers
```

```toml
[legacy_sshsig]
until = "2027-02-28"        # your end date; the default suggested here is two months
[[legacy_sshsig.allow]]
payload_type = "config"
subject = "config"
payload_sha512 = "THE 128 HEX DIGITS FROM sha512sum"
namespace = "countersign"
allowed_signer = "PRINCIPAL ssh-ed25519 AAAA..."   # the line from allowed_signers, without options
```

Only those bytes are accepted through the old signature, only until the
date (00:00 UTC), and never again once a signet-signed config has been
accepted. Until then that file has a classical signature only.

## 4. Trust directory and state

As postQ's `docs/ceremony.md` step 5 (directory `/etc/signet/countersign`),
taking the pin line from the signing machine and checking it here as
`docs/install.md` section 4 shows. Then, once:

```sh
sudo countersign-admin signet-init
sudo countersign-admin check
```

`check` should say the config is signed by your SSH principal with
"LEGACY ... accepted only until" and the date, and "audit checkpoints: on".

## 5. Sign with signet, before the date

```sh
signet sign --policy 1.toml --key KEY --signer ID --payload config.toml \
  --type config --subject config --generation 1
```

Collect the second signature in the same `config.toml.signet`, copy it next
to `/etc/countersign/config.toml`, and run `sudo countersign-admin check`
again: it should now name the signet signers. From here the `.sig` and
`allowed_signers` files are no longer read; delete them.

## 6. Start

```sh
sudo systemctl daemon-reload
sudo systemctl start countersign.service   # one run by hand
sudo countersign-admin audit verify --pubkey AUDIT_HEX --pq-pubkey ~/audit-pq-key.pub
```

Turn the timer back on only when you're ready.

## If something goes wrong

- `--allowed-signers` on a command line is now refused with a pointer here.
- A bad `config.toml.signet` never falls back to the `.sig`: fix or remove
  the envelope.
- Past the date with no signet envelope, every run stops. Sign with signet
  (step 5); the legacy window can't be reopened, by design.

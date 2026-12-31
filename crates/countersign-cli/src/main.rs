//! `countersign`: rotate API keys on a schedule and revoke the old ones
//! only on proof that nothing uses them.

use std::path::PathBuf;
use std::process::ExitCode;

use countersign::app::{self, Out, RealNetwork, Run};
use countersign::config;
use countersign::demo;
use countersign::trust::{self, SignedBy, TrustPaths};
use countersign_core::Resolution;

const USAGE: &str = "\
usage: countersign [--config PATH] [--trust-dir DIR] [--signet-state DIR] [--subject NAME]
                   [--insecure-unsigned-config] COMMAND

The config must be signed with signet (config.toml.signet beside it), checked
against the pinned policy in --trust-dir (default /etc/signet/countersign),
payload type config, subject --subject (default config). See docs/install.md.

  check                      read-only: reach every provider and compare what they hold
  init SECRET [--key-id ID]  adopt the key that's live today as generation 0
  tick                       rotate what's due, advance what's in flight (the timer runs this)
  rotate SECRET              start a rotation now
  burn SECRET... | --all     rotate now and revoke old keys as soon as the new ones work
  status                     where each secret stands
  resolve SECRET --revoke | --drain | --rolled-back
                             act on a hold
  audit verify [--pubkey HEX] [--pq-pubkey FILE|-] [--expect-checkpoint SEQ:HASH]
                             check the audit log's chain, signatures and checkpoints
                             (FILE - reads the key from stdin)
  audit checkpoint-now SEQ:HASH
                             add the first checkpoint, once, to a log that
                             predates checkpoints; SEQ:HASH is the log's last
                             entry as the journal recorded it
  audit-pubkey               print this host's audit public keys
  keygen DIR                 make the fingerprint, audit and checkpoint keys in DIR
  keygen --pq-only DIR       make just the checkpoint key (hosts set up before it)
  signet-init                create signet's empty state (install time; run
                             it through countersign-admin, as the service user)
  demo                       two simulated rotations, narrated; no network

Exit codes: 0 fine, 1 something failed, 2 usage, 3 a person needs to look.";

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Keep keys out of core dumps and other processes' reach, and make every
/// file this process creates private.
fn harden() {
    // SAFETY: plain syscalls with constant arguments; no memory is shared.
    unsafe {
        libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
        let none = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        libc::setrlimit(libc::RLIMIT_CORE, &none);
        libc::umask(0o077);
    }
}

fn print(out: &Out) -> ExitCode {
    for line in &out.lines {
        if line.starts_with("error:") || line.starts_with("ALARM:") {
            eprintln!("{line}");
        } else {
            println!("{line}");
        }
    }
    ExitCode::from(out.code())
}

fn usage(msg: &str) -> ExitCode {
    eprintln!("{msg}\n\n{USAGE}");
    ExitCode::from(2)
}

fn main() -> ExitCode {
    harden();
    let mut config_path = PathBuf::from(config::DEFAULT_CONFIG);
    let mut trust = TrustPaths::default();
    let mut insecure = false;
    let mut args = Vec::new();
    let mut it = std::env::args().skip(1);
    while let Some(a) = it.next() {
        match a.as_str() {
            "--config" => match it.next() {
                Some(p) => config_path = p.into(),
                None => return usage("--config needs a path"),
            },
            "--trust-dir" => match it.next() {
                Some(p) => trust.trust_dir = p.into(),
                None => return usage("--trust-dir needs a path"),
            },
            "--signet-state" => match it.next() {
                Some(p) => trust.signet_state = p.into(),
                None => return usage("--signet-state needs a path"),
            },
            "--subject" => match it.next() {
                Some(p) => trust.subject = p,
                None => return usage("--subject needs a name"),
            },
            "--allowed-signers" => {
                return usage(
                    "--allowed-signers is gone: the config is now signed with signet. See docs/migration-signet.md",
                );
            }
            "--insecure-unsigned-config" => insecure = true,
            _ => args.push(a),
        }
    }
    let args: Vec<&str> = args.iter().map(String::as_str).collect();

    match args.as_slice() {
        ["demo"] => {
            demo::demo();
            return ExitCode::SUCCESS;
        }
        ["--version" | "-V"] => {
            println!("countersign {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        [] | ["help" | "--help" | "-h"] => {
            println!("countersign {}\n\n{USAGE}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        ["keygen", dir] => return print(&app::keygen(&PathBuf::from(dir), false)),
        ["keygen", "--pq-only", dir] => return print(&app::keygen(&PathBuf::from(dir), true)),
        ["signet-init"] => {
            return match trust::init_state(&trust.signet_state) {
                Ok(()) => {
                    println!("created an empty signet state in {}", trust.signet_state.display());
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::from(1)
                }
            };
        }
        _ => {}
    }

    let app = match app::load(&config_path, &trust, insecure, now()) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(1);
        }
    };
    match &app.signed_by {
        None => eprintln!("warning: running on an UNSIGNED config; anyone who can edit it can redirect your keys"),
        Some(by @ SignedBy::LegacySshsig { .. }) => eprintln!("warning: config signed by {by}"),
        Some(_) => {}
    }
    let net = RealNetwork::new();
    let out = match args.as_slice() {
        ["check"] => app::check(&app, &net),
        ["init", secret] => app::init(&app, &net, now(), secret, None),
        ["init", secret, "--key-id", id] => app::init(&app, &net, now(), secret, Some(id.to_string())),
        ["tick"] => app::run(&app, &net, now(), Run::Tick),
        ["rotate", secret] => app::run(&app, &net, now(), Run::Rotate(secret.to_string())),
        ["burn", "--all"] => app::run(&app, &net, now(), Run::Burn(app.config.order())),
        ["burn", secrets @ ..] if !secrets.is_empty() => {
            app::run(&app, &net, now(), Run::Burn(secrets.iter().map(|s| s.to_string()).collect()))
        }
        ["status"] => app::status(&app, now()),
        ["resolve", secret, how] => {
            let how = match *how {
                "--revoke" => Resolution::Revoke,
                "--drain" => Resolution::Drain,
                "--rolled-back" => Resolution::RolledBack,
                _ => return usage("resolve takes --revoke, --drain or --rolled-back"),
            };
            app::resolve(&app, &net, now(), secret, how)
        }
        ["audit", "verify", rest @ ..] => {
            let mut v = app::VerifyArgs::default();
            let mut it = rest.iter();
            while let Some(flag) = it.next() {
                let val = match it.next() {
                    Some(x) => *x,
                    None => return usage("audit verify flags each take a value"),
                };
                let slot = match *flag {
                    "--pubkey" => &mut v.pubkey,
                    "--pq-pubkey" => &mut v.pq_pubkey,
                    "--expect-checkpoint" => &mut v.expect_checkpoint,
                    _ => return usage("audit verify takes --pubkey HEX, --pq-pubkey FILE|- and --expect-checkpoint SEQ:HASH"),
                };
                if slot.replace(val).is_some() {
                    return usage("each audit verify flag may be given once");
                }
            }
            app::audit_verify(&app, &v)
        }
        ["audit", "checkpoint-now", head] => app::audit_checkpoint_now(&app, now(), head),
        ["audit-pubkey"] => app::audit_pubkey(&app.creds),
        _ => return usage("unknown command"),
    };
    print(&out)
}

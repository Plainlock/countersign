//! Helpers shared by the integration tests.

/// OpenSSH SSHSIG signing and verifying, for testing the legacy path. This
/// was Countersign's own checker before signet; it now lives only in tests.
pub mod sshsig;

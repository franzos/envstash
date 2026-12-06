use std::path::Path;

use colored::Colorize;

use crate::error::{Error, Result};
use crate::git;
use crate::util::subprocess::spawn_clean;

/// Check whether `gpg` is available on the system.
pub fn is_available() -> bool {
    crate::util::subprocess::is_available("gpg")
}

/// Read the default GPG recipient from git `user.signingkey`.
///
/// Returns `None` if not in a git repo or the key is not configured.
pub fn default_recipient(dir: &Path) -> Result<Option<String>> {
    git::signing_key(dir)
}

/// Resolve GPG recipients from explicit values or git signing key fallback.
///
/// If `explicit` is non-empty, returns it. Otherwise, falls back to the
/// git signing key via `default_recipient()`.
pub fn resolve_recipients(explicit: &[String], cwd: &Path) -> Result<Vec<String>> {
    if !explicit.is_empty() {
        return Ok(explicit.to_vec());
    }
    if let Some(key) = default_recipient(cwd)? {
        return Ok(vec![key]);
    }
    Err(Error::NoGpgRecipient)
}

pub fn list_secret_keys() -> Result<Vec<(String, String)>> {
    let output = spawn_clean("gpg")
        .args(["--list-secret-keys", "--with-colons", "--batch"])
        .output()
        .map_err(|e| Error::Gpg(format!("failed to run gpg --list-secret-keys: {e}")))?;

    if !output.status.success() {
        return Ok(vec![]);
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut keys = Vec::new();
    let mut current_key_id = None;

    for line in stdout.lines() {
        let fields: Vec<&str> = line.split(':').collect();
        if fields[0] == "sec" {
            current_key_id = fields.get(4).map(|s| s.to_string());
        } else if fields[0] == "uid"
            && let (Some(key_id), Some(uid)) = (current_key_id.take(), fields.get(9))
        {
            keys.push((key_id, uid.to_string()));
        }
    }

    Ok(keys)
}

/// Extract recipient key IDs from a GPG-encrypted file.
///
/// Runs `gpg --list-packets --batch <path>` and parses lines containing
/// `keyid ` to extract the key ID (last field on those lines).
pub fn key_recipients(path: &Path) -> Result<Vec<String>> {
    let output = spawn_clean("gpg")
        .args(["--list-packets", "--batch"])
        .arg(path)
        .output()
        .map_err(|e| Error::Gpg(format!("failed to run gpg --list-packets: {e}")))?;

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let combined = format!("{stdout}{stderr}");

    let mut keys = Vec::new();
    for line in combined.lines() {
        if let Some(pos) = line.find("keyid ") {
            let after = &line[pos + 6..];
            if let Some(key_id) = after.split_whitespace().next()
                && !key_id.is_empty()
            {
                keys.push(key_id.to_string());
            }
        }
    }

    Ok(keys)
}

/// One `pub` or `sub` record from `gpg --with-colons` output.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ColonKey {
    validity: String,
    bits: u32,
    algo: u32,
    created: u64,
    caps: String,
    curve: String,
}

impl ColonKey {
    fn from_fields(fields: &[&str]) -> Self {
        let field = |i: usize| fields.get(i).copied().unwrap_or("");
        Self {
            validity: field(1).to_string(),
            bits: field(2).parse().unwrap_or(0),
            algo: field(3).parse().unwrap_or(0),
            created: field(5).parse().unwrap_or(0),
            caps: field(11).to_string(),
            curve: field(16).to_string(),
        }
    }

    fn is_usable(&self) -> bool {
        !matches!(self.validity.chars().next(), Some('r' | 'e' | 'i' | 'd'))
    }

    fn can_encrypt(&self) -> bool {
        self.is_usable() && self.caps.contains('e')
    }

    fn strength(&self) -> Strength {
        match self.algo {
            // RSA, RSA encrypt-only
            1 | 2 if self.bits >= 3072 => Strength::Classical,
            1 | 2 => Strength::Weak(format!("rsa{}", self.bits)),
            // ElGamal
            16 | 20 => Strength::Weak(format!("elg{}", self.bits)),
            // ECDH
            18 => match self.curve.as_str() {
                "nistp384" | "nistp521" | "brainpoolP384r1" | "brainpoolP512r1" | "cv448"
                | "X448" => Strength::Classical,
                curve if self.bits > 0 && self.bits <= 256 => Strength::Weak(curve.to_string()),
                _ => Strength::Unknown,
            },
            // X25519, X448 (RFC 9580)
            25 => Strength::Weak("x25519".to_string()),
            26 => Strength::Classical,
            // GnuPG composite ML-KEM (Kyber) + ECC, curve field e.g. "ky768_cv25519"
            8 => Strength::PostQuantum,
            _ => Strength::Unknown,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Strength {
    Weak(String),
    Unknown,
    Classical,
    PostQuantum,
}

impl Strength {
    fn rank(&self) -> u8 {
        match self {
            Strength::Weak(_) => 0,
            Strength::Unknown => 1,
            Strength::Classical => 2,
            Strength::PostQuantum => 3,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PublicKey {
    fingerprint: String,
    primary: ColonKey,
    subkeys: Vec<ColonKey>,
}

impl PublicKey {
    /// The key gpg encrypts to: newest usable encryption subkey, else the primary; ties pick the weakest.
    fn encryption_key(&self) -> Option<&ColonKey> {
        if !self.primary.is_usable() || self.primary.caps.contains('D') {
            return None;
        }
        let subkeys: Vec<&ColonKey> = self.subkeys.iter().filter(|k| k.can_encrypt()).collect();
        let newest = subkeys.iter().map(|k| k.created).max();
        match newest {
            Some(t) => subkeys
                .into_iter()
                .filter(|k| k.created == t)
                .min_by_key(|k| k.strength().rank()),
            None => Some(&self.primary).filter(|k| k.can_encrypt()),
        }
    }
}

/// Parse `gpg --with-colons --fixed-list-mode --list-keys` output into keys.
fn parse_colon_keys(output: &str) -> Vec<PublicKey> {
    let mut keys: Vec<PublicKey> = Vec::new();
    let mut last_record = "";
    for line in output.lines() {
        let fields: Vec<&str> = line.split(':').collect();
        match fields[0] {
            "pub" => keys.push(PublicKey {
                fingerprint: String::new(),
                primary: ColonKey::from_fields(&fields),
                subkeys: Vec::new(),
            }),
            "sub" => {
                if let Some(key) = keys.last_mut() {
                    key.subkeys.push(ColonKey::from_fields(&fields));
                }
            }
            "fpr" if last_record == "pub" => {
                if let Some(key) = keys.last_mut() {
                    key.fingerprint = fields.get(9).copied().unwrap_or("").to_string();
                }
            }
            _ => {}
        }
        last_record = fields[0];
    }
    keys
}

/// Pick the single key a recipient string resolves to, and classify its encryption key.
fn select_recipient_key(recipient: &str, keys: &[PublicKey]) -> Result<(String, Strength)> {
    let key = match keys {
        [] => {
            return Err(Error::Gpg(format!(
                "no public key found for recipient '{recipient}'"
            )));
        }
        [key] => key,
        _ => {
            let fprs: Vec<&str> = keys.iter().map(|k| k.fingerprint.as_str()).collect();
            return Err(Error::Gpg(format!(
                "recipient '{recipient}' matches {} keys ({}); pass the full fingerprint of the intended key",
                keys.len(),
                fprs.join(", ")
            )));
        }
    };
    if key.fingerprint.is_empty() {
        return Err(Error::Gpg(format!(
            "could not read the fingerprint for recipient '{recipient}'"
        )));
    }
    let enc = key.encryption_key().ok_or_else(|| {
        Error::Gpg(format!(
            "recipient '{recipient}' ({}) has no usable encryption key",
            key.fingerprint
        ))
    })?;
    Ok((key.fingerprint.clone(), enc.strength()))
}

/// Resolve a recipient string to exactly one primary-key fingerprint via the keyring.
fn resolve_recipient_key(recipient: &str) -> Result<(String, Strength)> {
    let output = spawn_clean("gpg")
        .args([
            "--batch",
            "--with-colons",
            "--fixed-list-mode",
            "--list-keys",
            "--",
            recipient,
        ])
        .output()
        .map_err(|e| Error::Gpg(format!("failed to run gpg --list-keys: {e}")))?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    select_recipient_key(recipient, &parse_colon_keys(&stdout))
}

/// Encrypt data with GPG for the given recipients.
///
/// Each recipient is resolved to one primary-key fingerprint first, so
/// `--trust-model always` can only select the key that was inspected.
pub fn gpg_encrypt(data: &[u8], recipients: &[String]) -> Result<Vec<u8>> {
    if !is_available() {
        return Err(Error::GpgNotAvailable);
    }
    if recipients.is_empty() {
        return Err(Error::NoGpgRecipient);
    }

    let mut fingerprints = Vec::with_capacity(recipients.len());
    for r in recipients {
        let (fpr, strength) = resolve_recipient_key(r)?;
        if let Strength::Weak(algo) = strength {
            eprintln!(
                "{} recipient {r} ({fpr}) uses {algo}, which is no longer considered safe for long-lived secrets",
                "warning:".yellow()
            );
        }
        fingerprints.push(fpr);
    }

    let mut cmd = spawn_clean("gpg");
    cmd.arg("--encrypt")
        .arg("--armor")
        .arg("--batch")
        .arg("--yes")
        .arg("--trust-model")
        .arg("always");

    for fpr in &fingerprints {
        cmd.arg("--recipient").arg(fpr);
    }

    cmd.stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());

    let mut child = cmd
        .spawn()
        .map_err(|e| Error::Gpg(format!("failed to spawn gpg: {e}")))?;

    // Write data to gpg's stdin, dropping the handle before wait to signal EOF.
    {
        use std::io::Write;
        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| Error::Gpg("gpg stdin not available".into()))?;
        stdin
            .write_all(data)
            .map_err(|e| Error::Gpg(format!("failed to write to gpg stdin: {e}")))?;
    }

    let output = child
        .wait_with_output()
        .map_err(|e| Error::Gpg(format!("gpg wait failed: {e}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(Error::Gpg(format!("gpg --encrypt failed: {stderr}")));
    }

    Ok(output.stdout)
}

/// Decrypt a GPG-encrypted blob.
///
/// Shells out to `gpg --decrypt`. The user's gpg-agent handles passphrase
/// or hardware token interaction.
pub fn gpg_decrypt(data: &[u8]) -> Result<Vec<u8>> {
    if !is_available() {
        return Err(Error::GpgNotAvailable);
    }

    let mut cmd = spawn_clean("gpg");
    cmd.arg("--decrypt")
        .arg("--batch")
        .arg("--yes")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());

    let mut child = cmd
        .spawn()
        .map_err(|e| Error::Gpg(format!("failed to spawn gpg: {e}")))?;

    {
        use std::io::Write;
        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| Error::Gpg("gpg stdin not available".into()))?;
        stdin
            .write_all(data)
            .map_err(|e| Error::Gpg(format!("failed to write to gpg stdin: {e}")))?;
    }

    let output = child
        .wait_with_output()
        .map_err(|e| Error::Gpg(format!("gpg wait failed: {e}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(Error::Gpg(format!("gpg --decrypt failed: {stderr}")));
    }

    Ok(output.stdout)
}

/// Encrypt an AES key with GPG for the given recipients.
///
/// Convenience wrapper around [`gpg_encrypt`] for key wrapping.
pub fn wrap_key_gpg(aes_key: &[u8], recipients: &[String]) -> Result<Vec<u8>> {
    gpg_encrypt(aes_key, recipients)
}

/// Decrypt a GPG-encrypted blob back to the raw AES key.
///
/// Convenience wrapper around [`gpg_decrypt`] for key unwrapping.
pub fn unwrap_key_gpg(blob: &[u8]) -> Result<Vec<u8>> {
    gpg_decrypt(blob)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ED25519_CV25519: &str = "\
tru:o:1:1796573254:1:3:1:5
pub:u:255:22:264456D802EFE9AA:1796573254:::u:::cEC:::::ed25519:::0:
fpr:::::::::3D067065F3AAB3120EF356EE264456D802EFE9AA:
uid:u::::1796573254::EF79300322A7D18464906157B0D427FB44B9FC07::Alice Test <alice@example.invalid>::::::::::0:
sub:u:255:18:4FEEF4DA43839DFD:1796573254::::::e:::::cv25519::
fpr:::::::::420849E135675064CFC521744FEEF4DA43839DFD:
";

    const RSA2048: &str = "\
pub:u:2048:1:419800F314F78C42:1796573254:::u:::scESC::::::23::0:
fpr:::::::::B67DAA29C54B03969FE10E2F419800F314F78C42:
uid:u::::1796573254::F6F3DD8DDBABD815E927EDC7C0C9E72D8207269F::Rsa Test <rsa@example.invalid>::::::::::0:
sub:u:2048:1:9277C204980E1481:1796573265::::::e::::::23:
fpr:::::::::DDA9B73DDD764738C20545B29277C204980E1481:
";

    // The newer rsa2048 subkey is expired, so gpg falls back to the rsa4096 one.
    const RSA4096_WITH_EXPIRED_SUBKEY: &str = "\
pub:u:4096:1:C363C60B93D08086:1796573265:::u:::cEC::::::23::0:
fpr:::::::::4D77CA0BD9CDC0AAB963F1AAC363C60B93D08086:
uid:u::::1796573265::E1D1C94990C48D0C401751BE0759500985EAAA99::Big Rsa <big@example.invalid>::::::::::0:
sub:u:4096:1:0E6BABE6C9647264:1796573267::::::e::::::23:
fpr:::::::::777878319CACF7FE7C08AE8F0E6BABE6C9647264:
sub:e:2048:1:F5BE35AF7113A5CC:1796573269:1796573270:::::e::::::23:
fpr:::::::::610A56FD952315C82028D547F5BE35AF7113A5CC:
";

    // The newer cv25519 subkey is revoked, so gpg uses the nistp384 one.
    const NISTP384_WITH_REVOKED_SUBKEY: &str = "\
pub:u:384:19:43ED22BFBCB424AA:1796573254:::u:::scESC:::::nistp384:::0:
fpr:::::::::2FF993143FEAB8A413981BCC43ED22BFBCB424AA:
uid:u::::1796573254::817F17D57BB165F6C672999860F579BBECA57CD9::Nist Test <nist@example.invalid>::::::::::0:
sub:u:384:18:3B2D517454CF7850:1796573265::::::e:::::nistp384::
fpr:::::::::F84574A84B0F2B7EB79B0E9D3B2D517454CF7850:
sub:r:255:18:D063834C8E4A78DD:1796573269::::::e:::::cv25519::
fpr:::::::::86AD9623133D2DB032E7B4BBD063834C8E4A78DD:
";

    const KYBER: &str = "\
pub:u:384:19:2C8900F371DDD24C:1796573254:::u:::scESC:::::brainpoolP384r1:23::0:
fpr:::::::::8B08650D8217FF272E87AD4C2C8900F371DDD24C:
uid:u::::1796573254::108CFDA340F9B4C58DF9BA6448F794E06CAE9716::Pq Test <pq@example.invalid>::::::::::0:
sub:u:768:8:9135DFD1B14A3AF4:1796573254::::::e:::::ky768_bp256:8 23:
fpr:::::::::9135DFD1B14A3AF4C338203730973235AD2C5711D9048645A0FCA99DE1E372FB:
";

    const SECOND_ALICE: &str = "\
pub:u:255:22:243AFF680C70D2F3:1796573269:::u:::cEC:::::ed25519:::0:
fpr:::::::::A65D16397AD86A1812222C10243AFF680C70D2F3:
uid:u::::1796573269::A40547D773C67D55AA8BE6D331CE15FC9F92A56B::Alice Other <alice@example.invalid>::::::::::0:
sub:u:384:18:1111111111111111:1796573269::::::e:::::nistp384::
fpr:::::::::22222222222222222222222222221111111111111111:
";

    fn select(recipient: &str, colons: &str) -> Result<(String, Strength)> {
        select_recipient_key(recipient, &parse_colon_keys(colons))
    }

    #[test]
    fn colon_cv25519_is_weak() {
        let (fpr, strength) = select("alice@example.invalid", ED25519_CV25519).unwrap();
        assert_eq!(fpr, "3D067065F3AAB3120EF356EE264456D802EFE9AA");
        assert_eq!(strength, Strength::Weak("cv25519".to_string()));
    }

    #[test]
    fn colon_rsa2048_is_weak() {
        let (fpr, strength) = select("rsa@example.invalid", RSA2048).unwrap();
        assert_eq!(fpr, "B67DAA29C54B03969FE10E2F419800F314F78C42");
        assert_eq!(strength, Strength::Weak("rsa2048".to_string()));
    }

    #[test]
    fn colon_rsa4096_skips_expired_subkey() {
        let (_, strength) = select("big@example.invalid", RSA4096_WITH_EXPIRED_SUBKEY).unwrap();
        assert_eq!(strength, Strength::Classical);
    }

    #[test]
    fn colon_nistp384_skips_revoked_subkey() {
        let (_, strength) = select("nist@example.invalid", NISTP384_WITH_REVOKED_SUBKEY).unwrap();
        assert_eq!(strength, Strength::Classical);
    }

    #[test]
    fn colon_kyber_composite_is_post_quantum() {
        let (fpr, strength) = select("pq@example.invalid", KYBER).unwrap();
        assert_eq!(fpr, "8B08650D8217FF272E87AD4C2C8900F371DDD24C");
        assert_eq!(strength, Strength::PostQuantum);
    }

    #[test]
    fn colon_same_timestamp_subkeys_classify_as_weakest() {
        let colons = format!(
            "{ED25519_CV25519}sub:u:768:8:C8EA76FC6B44A0A2:1796573254::::::e:::::ky768_cv25519:8:\n"
        );
        let (_, strength) = select("alice@example.invalid", &colons).unwrap();
        assert_eq!(strength, Strength::Weak("cv25519".to_string()));
    }

    #[test]
    fn colon_newest_subkey_wins() {
        let colons = format!(
            "{ED25519_CV25519}sub:u:768:8:C8EA76FC6B44A0A2:1796573300::::::e:::::ky768_cv25519:8:\n"
        );
        let (_, strength) = select("alice@example.invalid", &colons).unwrap();
        assert_eq!(strength, Strength::PostQuantum);
    }

    #[test]
    fn colon_unknown_algorithm_is_unknown() {
        let colons = "\
pub:u:255:22:264456D802EFE9AA:1796573254:::u:::cEC:::::ed25519:::0:
fpr:::::::::3D067065F3AAB3120EF356EE264456D802EFE9AA:
sub:u:1024:99:4FEEF4DA43839DFD:1796573254::::::e:::::::
";
        let (_, strength) = select("x", colons).unwrap();
        assert_eq!(strength, Strength::Unknown);
    }

    #[test]
    fn colon_uid_matching_two_keys_is_error() {
        let colons = format!("{ED25519_CV25519}{SECOND_ALICE}");
        let err = select("alice@example.invalid", &colons)
            .unwrap_err()
            .to_string();
        assert!(err.contains("matches 2 keys"), "{err}");
        assert!(
            err.contains("3D067065F3AAB3120EF356EE264456D802EFE9AA"),
            "{err}"
        );
        assert!(
            err.contains("A65D16397AD86A1812222C10243AFF680C70D2F3"),
            "{err}"
        );
    }

    #[test]
    fn colon_no_match_is_error() {
        let err = select("nobody@example.invalid", "")
            .unwrap_err()
            .to_string();
        assert!(err.contains("no public key found"), "{err}");
    }

    #[test]
    fn colon_key_without_encryption_subkey_is_error() {
        let colons = "\
pub:u:255:22:243AFF680C70D2F3:1796573269:::u:::cC:::::ed25519:::0:
fpr:::::::::A65D16397AD86A1812222C10243AFF680C70D2F3:
";
        let err = select("x", colons).unwrap_err().to_string();
        assert!(err.contains("no usable encryption key"), "{err}");
    }

    #[test]
    fn colon_revoked_primary_is_error() {
        let colons = RSA2048.replacen("pub:u:", "pub:r:", 1);
        assert!(select("rsa@example.invalid", &colons).is_err());
    }

    #[test]
    fn gpg_availability_check() {
        // Just verify this doesn't panic; result depends on the environment.
        let _ = is_available();
    }

    #[test]
    fn wrap_fails_without_recipients() {
        if !is_available() {
            return; // skip
        }
        let key = [0u8; 32];
        let result = wrap_key_gpg(&key, &[]);
        assert!(result.is_err());
    }

    #[test]
    fn wrap_unwrap_round_trip() {
        if !is_available() {
            eprintln!("GPG not available, skipping wrap/unwrap round-trip test");
            return;
        }

        // Try to find a usable GPG key. If none exist, skip.
        let output = spawn_clean("gpg")
            .args(["--list-keys", "--with-colons", "--batch"])
            .output();

        let Ok(output) = output else { return };
        if !output.status.success() {
            return;
        }

        let stdout = String::from_utf8_lossy(&output.stdout);
        let recipient = stdout
            .lines()
            .filter(|l| l.starts_with("uid:") || l.starts_with("pub:"))
            .filter_map(|l| l.split(':').nth(4).filter(|s| !s.is_empty()))
            .next();

        let Some(recipient) = recipient else {
            eprintln!("No GPG keys found, skipping wrap/unwrap round-trip test");
            return;
        };

        let key = crate::crypto::aes::generate_key();
        let wrapped = wrap_key_gpg(&key, &[recipient.to_string()]).unwrap();
        assert!(!wrapped.is_empty());

        let unwrapped = unwrap_key_gpg(&wrapped).unwrap();
        assert_eq!(unwrapped, key);
    }

    #[test]
    fn default_recipient_returns_result() {
        // In a non-git temp dir, signing_key should be None.
        let dir = tempfile::tempdir().unwrap();

        // default_recipient delegates to git::signing_key. We just verify
        // it returns Ok (not panic). The actual value depends on global
        // git config.
        let result = default_recipient(dir.path());
        assert!(result.is_ok());
    }

    #[test]
    fn resolve_recipients_explicit() {
        let result = resolve_recipients(&["ABCD1234".to_string()], Path::new("/tmp")).unwrap();
        assert_eq!(result, vec!["ABCD1234".to_string()]);
    }

    #[test]
    fn resolve_recipients_empty_no_git_key() {
        let dir = tempfile::tempdir().unwrap();
        // resolve_recipients reads global git config, so the result depends
        // on whether the system has a global user.signingkey.
        let result = resolve_recipients(&[], dir.path());
        // If the system has a global signing key, this will succeed.
        // If not, it will return NoGpgRecipient. Both are valid.
        if let Ok(recipients) = &result {
            assert!(!recipients.is_empty());
        }
    }
}

// =============================================================================
// crypto.rs — Ed25519 keys and signatures as the agent protocol encodes them
//
// Keys and signatures travel as base64; a signature covers the serde_json
// bytes of the payload. Private files are written owner-only on Unix.
// =============================================================================
use base64::{engine::general_purpose, Engine as _};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use std::fs;
use std::path::Path;

// ─────────────────────────────────────────────────────────────────────────────
// decode_public_key — a base64-encoded Ed25519 public key.
// ─────────────────────────────────────────────────────────────────────────────
pub fn decode_public_key(base64_key: &str) -> Result<VerifyingKey, Box<dyn std::error::Error>> {
    let bytes = general_purpose::STANDARD.decode(base64_key.trim())?;
    let key_array: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "Public key must be exactly 32 bytes")?;
    Ok(VerifyingKey::from_bytes(&key_array)?)
}

// ─────────────────────────────────────────────────────────────────────────────
// decode_signature — a base64-encoded Ed25519 signature.
// ─────────────────────────────────────────────────────────────────────────────
pub fn decode_signature(base64_sig: &str) -> Result<Signature, Box<dyn std::error::Error>> {
    let bytes = general_purpose::STANDARD.decode(base64_sig.trim())?;
    let sig_array: [u8; 64] = bytes
        .try_into()
        .map_err(|_| "Signature must be exactly 64 bytes")?;
    Ok(Signature::from_bytes(&sig_array))
}

// ─────────────────────────────────────────────────────────────────────────────
// sign_payload — sign the serde_json bytes of `payload` (cross-platform
// deterministic), returning the signature as base64.
// ─────────────────────────────────────────────────────────────────────────────
pub fn sign_payload<T: serde::Serialize>(
    payload: &T,
    signing_key: &SigningKey,
) -> Result<String, Box<dyn std::error::Error>> {
    let bytes = serde_json::to_vec(payload)?;
    let signature = signing_key.sign(&bytes);
    Ok(general_purpose::STANDARD.encode(signature.to_bytes()))
}

// ─────────────────────────────────────────────────────────────────────────────
// verify_server_response — check a server reply's signature over the
// serde_json bytes of its payload.
// ─────────────────────────────────────────────────────────────────────────────
pub fn verify_server_response(
    payload: &serde_json::Value,
    signature_b64: &str,
    verifier: &VerifyingKey,
) -> Result<(), Box<dyn std::error::Error>> {
    let payload_bytes = serde_json::to_vec(payload)?;
    let signature = decode_signature(signature_b64)?;
    verifier
        .verify(&payload_bytes, &signature)
        .map_err(|_| "Server signature verification failed".into())
}

// ─────────────────────────────────────────────────────────────────────────────
// write_private_file — write with mode 0o600 on Unix; a regular write
// elsewhere.
// ─────────────────────────────────────────────────────────────────────────────
pub fn write_private_file(path: &Path, contents: &str) -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut options = fs::OpenOptions::new();
        options.create(true).write(true).truncate(true).mode(0o600);
        let mut file = options.open(path)?;
        use std::io::Write;
        file.write_all(contents.as_bytes())?;
    }

    #[cfg(not(unix))]
    {
        fs::write(path, contents)?;
    }

    Ok(())
}

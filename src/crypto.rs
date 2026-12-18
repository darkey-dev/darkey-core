//! Envelope encryption: Argon2id KEK -> vault master key -> per-project DEK -> secret values.
//! Symmetric cipher: XChaCha20-Poly1305 with context-bound associated data.

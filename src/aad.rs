//! Associated data binding each ciphertext to where it belongs. Fields are length-prefixed so
//! that ("ab", "c") and ("a", "bc") can never produce the same bytes.

pub(crate) fn build(purpose: &str, fields: &[&str]) -> Vec<u8> {
    let mut out = Vec::new();
    for part in std::iter::once(&"darkey/v1")
        .chain(std::iter::once(&purpose))
        .chain(fields)
    {
        out.extend_from_slice(&(part.len() as u32).to_be_bytes());
        out.extend_from_slice(part.as_bytes());
    }
    out
}

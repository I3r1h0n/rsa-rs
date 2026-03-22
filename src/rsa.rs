use crate::key::{RsaPrivateKey, RsaPublicKey};


// Encrypt with public key
pub fn rsa_encrypt(_data: &[u8], _public_key: &RsaPublicKey) -> Vec<u8> {
    return Vec::new()
}

// Decrypt with private key
pub fn rsa_decrypt(_encrypted_data: &[u8], _private_key: &RsaPrivateKey) -> Option<Vec<u8>> {
    return Some(Vec::new())
}

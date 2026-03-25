use crate::key::{RsaPrivateKey, RsaPublicKey};
use num_bigint::BigUint;
use rand::Rng;

// RSA encrypt

/// Encrypt data with a public key 
pub fn rsa_encrypt(data: &[u8], public_key: &RsaPublicKey) -> Vec<u8> {
    let k = public_key.key_size();
    let max_msg = k - 11; // PKCS#1 v1.5 overhead
    let mut result = Vec::new();

    for chunk in data.chunks(max_msg) {
        let padded = pkcs1_v15_pad(chunk, k);
        let m = BigUint::from_bytes_be(&padded);
        let c = m.modpow(&public_key.e, &public_key.n);
        // Output ciphertext block as fixed-size (k bytes)
        let c_bytes = to_fixed_bytes(&c, k);
        result.extend(c_bytes);
    }

    result
}

// RSA decrypt

/// Decrypt data with a private key
pub fn rsa_decrypt(encrypted_data: &[u8], private_key: &RsaPrivateKey) -> Option<Vec<u8>> {
    let k = private_key.key_size();
    if encrypted_data.len() % k != 0 {
        return None;
    }

    let mut result = Vec::new();

    for block in encrypted_data.chunks(k) {
        let c = BigUint::from_bytes_be(block);
        let m = rsa_decrypt_raw(&c, private_key);
        let padded = to_fixed_bytes(&m, k);
        let msg = pkcs1_v15_unpad(&padded)?;
        result.extend(msg);
    }

    Some(result)
}

// CRT-based decryption (faster)
fn rsa_decrypt_raw(c: &BigUint, key: &RsaPrivateKey) -> BigUint {
    // Chinese Remainder Theorem for speed
    let m1 = c.modpow(&key.dp, &key.p);
    let m2 = c.modpow(&key.dq, &key.q);

    // h = qi * (m1 - m2) mod p
    let h = if m1 >= m2 {
        (&key.qi * (&m1 - &m2)) % &key.p
    } else {
        // m1 < m2: add p to avoid underflow
        let diff = (&key.p - (&m2 - &m1) % &key.p) % &key.p;
        (&key.qi * diff) % &key.p
    };

    // m = m2 + h * q
    &m2 + &h * &key.q
}

// PKCS#1 v1.5 padding

fn pkcs1_v15_pad(msg: &[u8], k: usize) -> Vec<u8> {
    assert!(msg.len() <= k - 11, "Message too long for key size");

    let mut rng = rand::thread_rng();
    let ps_len = k - 3 - msg.len();

    let mut block = Vec::with_capacity(k);
    block.push(0x00);
    block.push(0x02); // encryption block type

    for _ in 0..ps_len {
        loop {
            let b: u8 = rng.r#gen(); 
            if b != 0 {
                block.push(b);
                break;
            }
        }
    }

    block.push(0x00); // separator
    block.extend_from_slice(msg);

    assert_eq!(block.len(), k);
    block
}

fn pkcs1_v15_unpad(block: &[u8]) -> Option<Vec<u8>> {
    if block.len() < 11 {
        return None;
    }
    if block[0] != 0x00 || block[1] != 0x02 {
        return None;
    }

    let mut sep = None;
    for i in 2..block.len() {
        if block[i] == 0x00 {
            if i < 10 {
                return None; // padding too short
            }
            sep = Some(i);
            break;
        }
    }

    let sep = sep?;
    Some(block[sep + 1..].to_vec())
}

// Helpers

fn to_fixed_bytes(n: &BigUint, size: usize) -> Vec<u8> {
    let bytes = n.to_bytes_be();
    if bytes.len() >= size {
        bytes[bytes.len() - size..].to_vec()
    } else {
        let mut padded = vec![0u8; size - bytes.len()];
        padded.extend(bytes);
        padded
    }
}

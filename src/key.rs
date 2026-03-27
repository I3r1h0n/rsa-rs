use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use num_bigint::{BigUint, RandBigInt};
use num_integer::Integer;
use num_traits::{One, Zero};
use rand::Rng;
use std::fs;

// Key structures

#[derive(Debug, Clone)]
pub struct RsaPublicKey {
    pub n: BigUint, // modulus
    pub e: BigUint, // public exponent
}

#[derive(Debug, Clone)]
pub struct RsaPrivateKey {
    pub n: BigUint,  // modulus
    pub e: BigUint,  // public exponent
    pub d: BigUint,  // private exponent
    pub p: BigUint,  // prime 1
    pub q: BigUint,  // prime 2
    pub dp: BigUint, // d mod (p-1)
    pub dq: BigUint, // d mod (q-1)
    pub qi: BigUint, // q^(-1) mod p
}

impl RsaPrivateKey {
    pub fn public_key(&self) -> RsaPublicKey {
        RsaPublicKey {
            n: self.n.clone(),
            e: self.e.clone(),
        }
    }

    /// Key size in bytes (size of modulus n).
    pub fn key_size(&self) -> usize {
        (self.n.bits() as usize + 7) / 8
    }
}

impl RsaPublicKey {
    pub fn key_size(&self) -> usize {
        (self.n.bits() as usize + 7) / 8
    }
}

// Key generation

/// Generate an RSA key pair of the given bit size
pub fn generate_rsa_keypair(key_size_bits: usize, verbose: bool) -> (RsaPrivateKey, RsaPublicKey) {
    let mut rng = rand::thread_rng();
    let half = key_size_bits / 2;
    let e = BigUint::from(65537u32);

    if verbose {
        info!("Key size: {} bits ({}-bit primes)", key_size_bits, half);
        info!("Public exponent e = {}", e);
    }

    let mut attempt = 0u32;

    loop {
        attempt += 1;
        let p = generate_prime(&mut rng, half);
        let q = generate_prime(&mut rng, half);
        if p == q {
            continue;
        }

        // Reject close primes
        let diff = if p > q {
            &p - &q
        } else {
            &q - &p
        };
        let min_distance = BigUint::one() << (half / 2);
        if diff < min_distance {
            if verbose {
                info!("Rejected: primes too close (|p-q| < 2^{})", half / 2);
            }
            continue;
        }

        let n = &p * &q;
        if n.bits() as usize != key_size_bits {
            continue; // ensure exact bit length
        }

        let p1 = &p - BigUint::one();
        let q1 = &q - BigUint::one();
        let phi = &p1 * &q1;

        if e.gcd(&phi) != BigUint::one() {
            continue;
        }

        let d = mod_inverse(&e, &phi).expect("e and phi must be coprime");
        let dp = &d % &p1;
        let dq = &d % &q1;
        let qi = mod_inverse(&q, &p).expect("q and p must be coprime");

        if verbose {
            info!("Found valid key pair on attempt {}", attempt);
            info!("  p  ({} bits) = {}", p.bits(), p);
            info!("  q  ({} bits) = {}", q.bits(), q);
            info!("  n  ({} bits) = {}", n.bits(), n);
            info!("  phi(n) = {}", phi);
            info!("  d  = {}", d);
            info!("  dp = d mod (p-1) = {}", dp);
            info!("  dq = d mod (q-1) = {}", dq);
            info!("  qi = q^(-1) mod p = {}", qi);
        }

        let priv_key = RsaPrivateKey {
            n: n.clone(),
            e: e.clone(),
            d,
            p,
            q,
            dp,
            dq,
            qi,
        };
        let pub_key = priv_key.public_key();
        return (priv_key, pub_key);
    }
}

// Prime generation (Miller-Rabin)

fn generate_prime<R: Rng>(rng: &mut R, bits: usize) -> BigUint {
    loop {
        let mut candidate = rng.gen_biguint(bits as u64);
        // Ensure it has the right bit length and is odd
        candidate.set_bit(bits as u64 - 1, true); // set high bit
        candidate.set_bit(0, true); // make odd

        // Reject Mersenne numbers
        if is_mersenne_number(&candidate) {
            continue;
        }

        // Reject Fermat numbers
        if is_fermat_number(&candidate) {
            continue;
        }

        if is_probably_prime(&candidate, 20) {
            return candidate;
        }
    }
}

/// Check if n is a Mersenne number (2^k - 1 for some k).
fn is_mersenne_number(n: &BigUint) -> bool {
    let n_plus_1 = n + BigUint::one();
    
    // A power of two has exactly one bit set: (x & (x-1)) == 0
    
    // For BigUint, we check that n+1 has exactly one bit set
    n_plus_1.bits() > 0 && n_plus_1.trailing_zeros().map_or(false, |tz| tz as u64 == n_plus_1.bits() - 1)
}

/// Check if n is a Fermat number (2^(2^k) + 1 for some k).
fn is_fermat_number(n: &BigUint) -> bool {
    if *n < BigUint::from(3u32) {
        return false;
    }
    let n_minus_1 = n - BigUint::one();
    // n-1 must be a power of two
    let bits = n_minus_1.bits();
    if bits == 0 {
        return false;
    }
    let tz = match n_minus_1.trailing_zeros() {
        Some(tz) => tz as u64,
        None => return false,
    };
    if tz != bits - 1 {
        return false; // not a power of two
    }

    // bits-1 == log2(n-1)
    let exp = bits - 1;
    exp > 0 && (exp & (exp - 1)) == 0
}

fn is_probably_prime(n: &BigUint, rounds: u32) -> bool {
    let one = BigUint::one();
    let two = &one + &one;

    if *n < two {
        return false;
    }
    if *n == two {
        return true;
    }
    if n.is_even() {
        return false;
    }

    // Small prime check
    let small_primes: &[u32] = &[
        3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67,
        71, 73, 79, 83, 89, 97, 101, 103, 107, 109, 113, 127, 131, 137, 139,
        149, 151, 157, 163, 167, 173, 179, 181, 191, 193, 197, 199, 211, 223,
        227, 229, 233, 239, 241, 251,
    ];
    for &sp in small_primes {
        let sp_big = BigUint::from(sp);
        if *n == sp_big {
            return true;
        }
        if (n % &sp_big).is_zero() {
            return false;
        }
    }

    // Write n-1 as 2^r * d
    let n_minus_1 = n - &one;
    let mut d = n_minus_1.clone();
    let mut r: u64 = 0;
    while d.is_even() {
        d >>= 1u32;
        r += 1;
    }

    let mut rng = rand::thread_rng();
    'witness: for _ in 0..rounds {
        // Pick random a in [2, n-2]
        let a = loop {
            let a = rng.gen_biguint(n.bits());
            if a >= two && a <= (&n_minus_1 - &one) {
                break a;
            }
        };

        let mut x = a.modpow(&d, n);
        if x == one || x == n_minus_1 {
            continue 'witness;
        }
        for _ in 0..r - 1 {
            x = x.modpow(&two, n);
            if x == n_minus_1 {
                continue 'witness;
            }
        }
        return false;
    }
    true
}

// Modular inverse (extended Euclidean)

pub fn mod_inverse(a: &BigUint, m: &BigUint) -> Option<BigUint> {
    use num_bigint::BigInt;
    use num_traits::Signed;

    let a = BigInt::from(a.clone());
    let m_int = BigInt::from(m.clone());

    let (mut old_r, mut r) = (a.clone(), m_int.clone());
    let (mut old_s, mut s) = (BigInt::one(), BigInt::zero());

    while !r.is_zero() {
        let q = &old_r / &r;
        let tmp_r = r.clone();
        r = &old_r - &q * &r;
        old_r = tmp_r;
        let tmp_s = s.clone();
        s = &old_s - &q * &s;
        old_s = tmp_s;
    }

    if old_r != BigInt::one() {
        return None;
    }

    if old_s.is_negative() {
        old_s += &m_int;
    }
    Some(old_s.to_biguint().unwrap())
}

// PEM / DER encoding (PKCS#1)

/// Save a private key to a PEM file (PKCS#1 format).
pub fn save_private_key_pem(key: &RsaPrivateKey, path: &str) -> Result<(), String> {
    let der = encode_rsa_private_key_der(key);
    let b64 = BASE64.encode(&der);
    let pem = format_pem("RSA PRIVATE KEY", &b64);
    fs::write(path, pem.as_bytes()).map_err(|e| format!("Cannot write '{}': {}", path, e))
}

/// Save a public key to a PEM file (PKCS#1 format).
pub fn save_public_key_pem(key: &RsaPublicKey, path: &str) -> Result<(), String> {
    let der = encode_rsa_public_key_der(key);
    let b64 = BASE64.encode(&der);
    let pem = format_pem("RSA PUBLIC KEY", &b64);
    fs::write(path, pem.as_bytes()).map_err(|e| format!("Cannot write '{}': {}", path, e))
}

/// Load a private key from a PEM file (PKCS#1 format).
pub fn load_private_key_pem(path: &str) -> Result<RsaPrivateKey, String> {
    let pem = fs::read_to_string(path).map_err(|e| format!("Cannot read '{}': {}", path, e))?;
    let der = parse_pem(&pem, "RSA PRIVATE KEY")?;
    decode_rsa_private_key_der(&der)
}

/// Load a public key from a PEM file (PKCS#1 format).
pub fn load_public_key_pem(path: &str) -> Result<RsaPublicKey, String> {
    let pem = fs::read_to_string(path).map_err(|e| format!("Cannot read '{}': {}", path, e))?;
    let der = parse_pem(&pem, "RSA PUBLIC KEY")?;
    decode_rsa_public_key_der(&der)
}

// PEM helpers

fn format_pem(label: &str, b64: &str) -> String {
    let mut out = format!("-----BEGIN {}-----\n", label);
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap());
        out.push('\n');
    }
    out.push_str(&format!("-----END {}-----\n", label));
    out
}

fn parse_pem(pem: &str, expected_label: &str) -> Result<Vec<u8>, String> {
    let begin = format!("-----BEGIN {}-----", expected_label);
    let end = format!("-----END {}-----", expected_label);

    let mut inside = false;
    let mut b64 = String::new();

    for line in pem.lines() {
        let line = line.trim();
        if line == begin {
            inside = true;
            continue;
        }
        if line == end {
            break;
        }
        if inside {
            b64.push_str(line);
        }
    }

    if b64.is_empty() {
        return Err(format!("No '{}' block found in PEM", expected_label));
    }

    BASE64
        .decode(&b64)
        .map_err(|e| format!("Invalid base64 in PEM: {}", e))
}

// ASN.1 DER encoding

fn der_encode_integer(value: &BigUint) -> Vec<u8> {
    let mut bytes = value.to_bytes_be();
    if !bytes.is_empty() && bytes[0] & 0x80 != 0 {
        bytes.insert(0, 0x00);
    }
    if bytes.is_empty() {
        bytes = vec![0x00];
    }
    let mut out = vec![0x02]; // INTEGER tag
    out.extend(der_encode_length(bytes.len()));
    out.extend(bytes);
    out
}

fn der_encode_length(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else if len < 0x100 {
        vec![0x81, len as u8]
    } else if len < 0x10000 {
        vec![0x82, (len >> 8) as u8, len as u8]
    } else if len < 0x1000000 {
        vec![0x83, (len >> 16) as u8, (len >> 8) as u8, len as u8]
    } else {
        vec![
            0x84,
            (len >> 24) as u8,
            (len >> 16) as u8,
            (len >> 8) as u8,
            len as u8,
        ]
    }
}

fn der_encode_sequence(contents: &[u8]) -> Vec<u8> {
    let mut out = vec![0x30]; // SEQUENCE tag
    out.extend(der_encode_length(contents.len()));
    out.extend(contents);
    out
}

fn encode_rsa_public_key_der(key: &RsaPublicKey) -> Vec<u8> {
    let mut contents = Vec::new();
    contents.extend(der_encode_integer(&key.n));
    contents.extend(der_encode_integer(&key.e));
    der_encode_sequence(&contents)
}

fn encode_rsa_private_key_der(key: &RsaPrivateKey) -> Vec<u8> {
    let mut contents = Vec::new();
    contents.extend(der_encode_integer(&BigUint::zero())); // version = 0
    contents.extend(der_encode_integer(&key.n));
    contents.extend(der_encode_integer(&key.e));
    contents.extend(der_encode_integer(&key.d));
    contents.extend(der_encode_integer(&key.p));
    contents.extend(der_encode_integer(&key.q));
    contents.extend(der_encode_integer(&key.dp));
    contents.extend(der_encode_integer(&key.dq));
    contents.extend(der_encode_integer(&key.qi));
    der_encode_sequence(&contents)
}

// ASN.1 DER decoding

struct DerReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> DerReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn read_byte(&mut self) -> Result<u8, String> {
        if self.pos >= self.data.len() {
            return Err("Unexpected end of DER data".into());
        }
        let b = self.data[self.pos];
        self.pos += 1;
        Ok(b)
    }

    fn read_length(&mut self) -> Result<usize, String> {
        let first = self.read_byte()?;
        if first < 0x80 {
            Ok(first as usize)
        } else {
            let num_bytes = (first & 0x7f) as usize;
            if num_bytes > 4 {
                return Err("DER length too large".into());
            }
            let mut len: usize = 0;
            for _ in 0..num_bytes {
                len = (len << 8) | self.read_byte()? as usize;
            }
            Ok(len)
        }
    }

    fn read_integer(&mut self) -> Result<BigUint, String> {
        let tag = self.read_byte()?;
        if tag != 0x02 {
            return Err(format!("Expected INTEGER tag (0x02), got 0x{:02x}", tag));
        }
        let len = self.read_length()?;
        if self.pos + len > self.data.len() {
            return Err("INTEGER extends beyond DER data".into());
        }
        let bytes = &self.data[self.pos..self.pos + len];
        self.pos += len;
        // Skip leading zero byte (sign padding)
        let bytes = if !bytes.is_empty() && bytes[0] == 0x00 {
            &bytes[1..]
        } else {
            bytes
        };
        if bytes.is_empty() {
            Ok(BigUint::zero())
        } else {
            Ok(BigUint::from_bytes_be(bytes))
        }
    }

    fn enter_sequence(&mut self) -> Result<usize, String> {
        let tag = self.read_byte()?;
        if tag != 0x30 {
            return Err(format!("Expected SEQUENCE tag (0x30), got 0x{:02x}", tag));
        }
        self.read_length()
    }
}

fn decode_rsa_public_key_der(der: &[u8]) -> Result<RsaPublicKey, String> {
    let mut reader = DerReader::new(der);
    reader.enter_sequence()?;
    let n = reader.read_integer()?;
    let e = reader.read_integer()?;
    Ok(RsaPublicKey { n, e })
}

fn decode_rsa_private_key_der(der: &[u8]) -> Result<RsaPrivateKey, String> {
    let mut reader = DerReader::new(der);
    reader.enter_sequence()?;
    let version = reader.read_integer()?;
    if !version.is_zero() {
        return Err(format!("Unsupported PKCS#1 version: {}", version));
    }
    let n = reader.read_integer()?;
    let e = reader.read_integer()?;
    let d = reader.read_integer()?;
    let p = reader.read_integer()?;
    let q = reader.read_integer()?;
    let dp = reader.read_integer()?;
    let dq = reader.read_integer()?;
    let qi = reader.read_integer()?;
    Ok(RsaPrivateKey {
        n,
        e,
        d,
        p,
        q,
        dp,
        dq,
        qi,
    })
}

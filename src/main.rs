use clap::Parser;
use std::io::Write;

#[macro_use]
mod log;
mod key;
mod rsa;

use key::{
    generate_rsa_keypair, 
    load_private_key_pem, 
    load_public_key_pem, 
    save_private_key_pem,
    save_public_key_pem,
};
use rsa::{rsa_decrypt, rsa_encrypt};

#[derive(Parser, Debug)]
#[command(author, version, about = "RSA encryption/decryption tool")]
struct Cli {
    /// Encrypt the input
    #[arg(short, long, action, conflicts_with = "decrypt")]
    encrypt: bool,

    /// Decrypt the input
    #[arg(short, long, action, conflicts_with = "encrypt")]
    decrypt: bool,

    /// Generate key pair and save to files (provide base name)
    #[arg(long, conflicts_with_all = ["encrypt", "decrypt"])]
    keygen: Option<String>,

    /// Key size in bits for key generation (default: 2048)
    #[arg(long, default_value_t = 2048)]
    bits: usize,

    /// Print intermediate state
    #[arg(short, long, action)]
    verbose: bool,

    /// Path to key file (public key for encrypt, private key for decrypt)
    #[arg(short, long)]
    key: Option<String>,

    /// Input as a plain text string
    #[arg(long, conflicts_with_all = ["bytes", "file"])]
    string: Option<String>,

    /// Input as hex bytes (e.g. "48656c6c6f" or "\x48\x65\x6c\x6c\x6f")
    #[arg(long, conflicts_with_all = ["string", "file"])]
    bytes: Option<String>,

    /// Path to an input file
    #[arg(long, conflicts_with_all = ["string", "bytes"])]
    file: Option<String>,

    /// Write output to a file
    #[arg(long)]
    file_out: Option<String>,
}

fn main() {
    let cli = Cli::parse();

    if !cli.encrypt && !cli.decrypt && cli.keygen.is_none() {
        error!("Pick a mode: --encrypt, --decrypt, or --keygen <name>");
        return;
    }

    // Key generation mode
    if let Some(name) = &cli.keygen {
        let bits = cli.bits;
        if bits < 512 {
            error!("Key size must be at least 512 bits");
            return;
        }
        if bits % 2 != 0 {
            error!("Key size must be even");
            return;
        }

        info!("Generating {}-bit RSA key pair...", bits);
        let (priv_key, pub_key) = generate_rsa_keypair(bits);

        let priv_path = format!("{}.pem", name);
        let pub_path = format!("{}.pub.pem", name);

        if let Err(e) = save_private_key_pem(&priv_key, &priv_path) {
            error!("{}", e);
            return;
        }
        info!("Private key saved to '{}'", priv_path);

        if let Err(e) = save_public_key_pem(&pub_key, &pub_path) {
            error!("{}", e);
            return;
        }
        info!("Public key saved to '{}'", pub_path);
        return;
    }

    // Encrypt / Decrypt mode — need key and input
    let key_path = match &cli.key {
        Some(k) => k.clone(),
        None => {
            error!("Provide a key file with --key");
            return;
        }
    };

    if cli.string.is_none() && cli.bytes.is_none() && cli.file.is_none() {
        error!("Provide input: --string, --bytes, or --file");
        return;
    }

    // Read input bytes
    let input: Vec<u8> = if let Some(s) = &cli.string {
        s.as_bytes().to_vec()
    } else if let Some(s) = &cli.bytes {
        match parse_hex_bytes(s) {
            Ok(b) => b,
            Err(e) => {
                error!("Invalid --bytes: {}", e);
                return;
            }
        }
    } else {
        let path = cli.file.as_ref().unwrap();
        match std::fs::read(path) {
            Ok(b) => b,
            Err(e) => {
                error!("Cannot read file '{}': {}", path, e);
                return;
            }
        }
    };

    if input.is_empty() {
        error!("Input is empty");
        return;
    }

    let result = if cli.encrypt {
        // Load public key
        let pub_key = match load_public_key_pem(&key_path) {
            Ok(k) => k,
            Err(e) => {
                error!("Cannot load public key: {}", e);
                return;
            }
        };

        let max_msg = pub_key.key_size() - 11;
        if cli.verbose {
            info!("Key size: {} bits ({} bytes)", pub_key.n.bits(), pub_key.key_size());
            info!("Max message per block: {} bytes", max_msg);
            info!("Input: {} bytes ({} block(s))", input.len(),
                  (input.len() + max_msg - 1) / max_msg);
        }

        info!("Encrypting {} byte(s)...", input.len());
        rsa_encrypt(&input, &pub_key)
    } else {
        // Load private key
        let priv_key = match load_private_key_pem(&key_path) {
            Ok(k) => k,
            Err(e) => {
                error!("Cannot load private key: {}", e);
                return;
            }
        };

        if cli.verbose {
            info!("Key size: {} bits ({} bytes)", priv_key.n.bits(), priv_key.key_size());
            info!("Input: {} bytes ({} block(s))", input.len(),
                  input.len() / priv_key.key_size());
        }

        info!("Decrypting {} byte(s)...", input.len());
        match rsa_decrypt(&input, &priv_key) {
            Some(data) => data,
            None => {
                error!("Decryption failed (invalid padding or corrupt data)");
                return;
            }
        }
    };

    // -----------------------------------------------------------------------
    // Output
    // -----------------------------------------------------------------------
    if let Some(path) = &cli.file_out {
        match std::fs::write(path, &result) {
            Ok(_) => info!("Output written to '{}' ({} bytes)", path, result.len()),
            Err(e) => {
                error!("Cannot write file '{}': {}", path, e);
            }
        }
    } else {
        let stdout = std::io::stdout();
        let mut out = stdout.lock();
        out.write_all(&result).unwrap();
        // Add newline if output is not empty
        if !result.is_empty() {
            writeln!(out).unwrap();
        }
    }
}

fn parse_hex_bytes(s: &str) -> Result<Vec<u8>, String> {
    let s = s.trim();

    if s.contains(r"\x") {
        let b = s.as_bytes();
        let mut bytes = Vec::new();
        let mut i = 0;
        while i < b.len() {
            if b[i] == b'\\' {
                if i + 3 >= b.len() || b[i + 1] != b'x' {
                    return Err(format!("Expected \\xHH at position {}", i));
                }
                let hex = &s[i + 2..i + 4];
                let byte = u8::from_str_radix(hex, 16)
                    .map_err(|_| format!("Invalid hex byte \\x{}", hex))?;
                bytes.push(byte);
                i += 4;
            } else if b[i].is_ascii_whitespace() {
                i += 1;
            } else {
                return Err(format!(
                    "Unexpected character {:?} at position {}",
                    b[i] as char, i
                ));
            }
        }
        Ok(bytes)
    } else {
        let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
        if s.len() % 2 != 0 {
            return Err("Plain hex string must have an even number of characters".into());
        }
        (0..s.len())
            .step_by(2)
            .map(|i| {
                u8::from_str_radix(&s[i..i + 2], 16)
                    .map_err(|_| format!("Invalid hex pair '{}'", &s[i..i + 2]))
            })
            .collect()
    }
}

use clap::Parser;
use std::io::Write;

#[macro_use]
mod log;
mod rsa;
mod key;

#[derive(Parser, Debug)]
#[command(author, version, about)]
struct Cli {
    /// Encrypt the input
    #[arg(short, long, action, conflicts_with = "decrypt")]
    encrypt: bool,

    /// Decrypt the input
    #[arg(short, long, action, conflicts_with = "encrypt")]
    decrypt: bool,

    /// Generate key pair
    #[arg(long, action, conflicts_with_all = ["encrypt", "decrypt"])]
    keygen: Option<String>,

    /// Print intermediate state
    #[arg(short, long, action)]
    verbose: bool,

    /// Path to key file
    #[arg(short, long)]
    key: String,

    /// Input as a plain text string
    #[arg(long, conflicts_with_all = ["bytes", "file"])]
    string: Option<String>,

    /// Input as hex bytes
    #[arg(long, conflicts_with_all = ["string", "file"])]
    bytes: Option<String>,

    /// Path to a input file
    #[arg(long, conflicts_with_all = ["string", "bytes"])]
    file: Option<String>,

    /// Write output to a file
    #[arg(long)]
    file_out: Option<String>,
}

fn main() {
    let cli = Cli::parse();

    if !cli.encrypt && !cli.decrypt && !cli.keygen.is_some() {
        error!("Pick a mode: --encrypt, --decrypt or --keygen");
        return;
    }

    if cli.keygen.is_some() {
        info!("Keygen");
        return;
    }
 
    if cli.string.is_none() && cli.bytes.is_none() && cli.file.is_none() {
        error!("Provide input: --string, --bytes, or --file");
        return;
    }

    // Parse the key file
    let key: Vec<u8> = Vec::new();

    // Read input bytes
    let input: Vec<u8> = if let Some(s) = &cli.string {
        s.as_bytes().to_vec()
    } else if let Some(s) = &cli.bytes {
        match parse_hex_bytes(s) {
            Ok(b) => b,
            Err(e) => { error!("Invalid --bytes: {}", e); return; }
        }
    } else {
        let path = cli.file.as_ref().unwrap();
        match std::fs::read(path) {
            Ok(b) => b,
            Err(e) => { error!("Cannot read file '{}': {}", path, e); return; }
        }
    };

    if input.is_empty() {
        error!("Input is empty");
        return;
    }

    let result = if cli.encrypt {
        info!("Encrypting {} byte(s)", input.len());
        Vec::new()
    } else {
        info!("Decrypting {} byte(s)", input.len());
        Vec::new()
    };

    // Output
    if let Some(path) = &cli.file_out {
        match std::fs::write(path, &result) {
            Ok(_) => { info!("Output written to '{}'", path); }
            Err(e) => { error!("Cannot write file '{}': {}", path, e); return; }
        }
    } else {
        let stdout = std::io::stdout();
        let mut out = stdout.lock();
        for b in &result {
            write!(out, "\\x{:02x}", b).unwrap();
        }
        writeln!(out).unwrap();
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
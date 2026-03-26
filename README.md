# Rust RSA implementation

## Description
This repo is simple implementation of RSA algorithm in rust. RSA is implemented from scratch, except some basic dependencies: `num-bigint`, `num-integer`, `rand` and `base64`. I also used `clap` for CLI. This project is part of my undergraduate cryptography course. See my other repos.

## Usage

Here is the help output:
```shell
RSA encryption/decryption tool

Usage: rsa-rs.exe [OPTIONS]

Options:
  -e, --encrypt              Encrypt the input
  -d, --decrypt              Decrypt the input
      --keygen <KEYGEN>      Generate key pair and save to files (provide base name)
      --bits <BITS>          Key size in bits for key generation [default: 2048]
  -v, --verbose              Print intermediate state
  -k, --key <KEY>            Path to key file (public key for encrypt, private key for decrypt)
      --string <STRING>      Input as a plain text string
      --bytes <BYTES>        Input as hex bytes
      --file <FILE>          Path to an input file
      --file-out <FILE_OUT>  Write output to a file
  -h, --help                 Print help
  -V, --version              Print version
```

Bellow is the example commands. Key generation:
```shell
cargo run -- --keygen testkey --bits 2048
```

String encryption:
```shell
cargo run -- --encrypt --key testkey.pub.pem --string "Secret line from Epstein files" --file-out encrypted.bin
```

File decryption:
```shell
cargo run -- --decrypt --key testkey.pem --file encrypted.bin
```

## RSA details

I will not go into details on RSA algorithm, since it's quite complicated topic for one github readme =) But, if you willing to understanв how it works and go into details, you can follow the links I left below.

### Math basis

Just for a basic understanding of RSA, you need to know at least about this topics (_don't be scared, all you need to understand them is number theory_):
- [Modular arithmetic](https://mathmonks.com/modular-arithmetic)
- [Coprime integers](https://en.wikipedia.org/wiki/Coprime_integers)
- [Chinese Remainder Theorem](https://mathmonks.com/remainder-theorem/chinese-remainder-theorem)
- [Euler's phi function](https://en.wikipedia.org/wiki/Euler's_totient_function)
- [Greatest common divisor](https://en.wikipedia.org/wiki/Greatest_common_divisor)
- [Miller-Rabin primality test](https://kconrad.math.uconn.edu/blurbs/ugradnumthy/millerrabin.pdf)

### Rivest, Shamir, Adleman

And, the RSA itself. The actual algorithm is simple and genius: [RSA Cryptosystem](https://en.wikipedia.org/wiki/RSA_cryptosystem). I also recommend to try the Crypt-Tools online [RSA Step by Step](https://www.cryptool.org/en/cto/rsa-step-by-step/).

### PKCS and ASN

Next part - [PKCS#1](http://rfc.nop.hu/crypto/pkcs/PKCS-1.pdf) and [ASN.1 DER and PEM](https://mbed-tls.readthedocs.io/en/latest/kb/cryptography/asn1-key-structures-in-der-and-pem/). I strongly recommend you to read them to fully understand the implementation.

## Extra

And, as always - there is a `--verbose` flag presented. Key generation:
```text
rsa-rs.exe --keygen testkey --bits 2048 --verbose
[info] Generating 2048-bit RSA key pair...
[info] Key size: 2048 bits (1024-bit primes)
[info] Public exponent e = 65537
[info] Found valid key pair on attempt 1
[info]   p  (1024 bits) = 1660...7259
[info]   q  (1024 bits) = 1695...6773
[info]   n  (2048 bits) = 2814....5207
[info]   phi(n) = 2814....1176
[info]   d  = 1446....7353
[info]   dp = d mod (p-1) = 1039...6969
[info]   dq = d mod (q-1) = 4953...1717
[info]   qi = q^(-1) mod p = 8387...8937
[info] Private key saved to 'testkey.pem'
[info] Public key saved to 'testkey.pub.pem'
```

Encryption:
```text
rsa-rs.exe --encrypt --key testkey.pub.pem --string "Secret line from Epstein files" --file-out encrypted.bin --verbose
[info] Key size: 2048 bits (256 bytes)
[info] Max message per block: 245 bytes
[info] Input: 30 bytes (1 block(s))
[info] Encrypting 30 byte(s)...
[info] --- Encrypt block 0 ---
[info]   Plaintext (30 bytes): 5365..6573
[info]   PKCS#1 v1.5 padded (256 bytes): 0002...f2928... (256 total)
[info]   m = 1148....32755
[info]   c = m^e mod n
[info]     e = 65537
[info]     n = 2814....5207
[info]     c = 2299...0563
[info]   Ciphertext (256 bytes): b62f...e27c... (256 total)
[info] Output written to 'encrypted.bin' (256 bytes)
```

## Creds

prod by _I3r1h0n_.
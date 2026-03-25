# Init

```shell
cargo run -- --keygen testkey --bits 2048

cargo run -- --encrypt --key testkey.pub.pem --string "Secret line from Epstein files" --file_out encrypted.bin

cargo run -- --decrypt --key testkey.pem --file encrypted.bin
```

## Creds

prod by _I3r1h0n_.
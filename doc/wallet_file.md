# Wallet file specifications

| Status                 | Stable        |
| ---------------------- | ------------- |
| Wallet format version  | 1             |
| Payload format version | 1             |
| Encoding               | Binary        |
| Integer byte order     | Little-endian |
| Encryption             | AES-256-GCM   |
| Supported KDFs         | PBKDF2-HMAC-SHA512 (id 1), Argon2id (id 2) |

This document specifies the binary format of a wallet file produced by the `encrypt_wallet` function. 

The same ciphertext is used for:

- **`.eQ` files** - raw encrypted share bytes written to disk
- **SVG shares** - the same bytes embedded as pixel colour data

Shamir’s Secret Sharing, when enabled, splits this ciphertext into multiple shares; each share is stored as its own `.eQ` or `.svg` file.

The format is self-describing and forward-compatible for new KDFs via the KDF ID and length-prefixed parameter block. All offsets in this document are zero-based.

---

# High-Level Structure

A wallet file consists of two main parts:

1. **Wallet header** (authenticated, not encrypted)
2. **Encrypted payload** (nonce + ciphertext + authentication tag)

The header is used as **Additional Authenticated Data (AAD)** during encryption.

- All variable-length fields are length-prefixed
- Header authentication prevents parameter tampering and KDF downgrade attacks
- New KDFs are added by defining a new KDF ID and parameter layout


---

# 1. Wallet Header layout

## Version 1

```
┌────────────────────────────────────────────────────────────┐
│ Magic                 │ 2 bytes  │ offset 0 .. 1           │
├────────────────────────────────────────────────────────────┤
│ Wallet Version        │ 1 byte   │ offset 2                │
├────────────────────────────────────────────────────────────┤
│ KDF ID                │ 1 byte   │ offset 3                │
│ KDF parameter length  │ 4 bytes  │ offset 4 .. 7           │
│ KDF parameter data    │ X bytes  │ offset 8 .. 8+X-1       │
├────────────────────────────────────────────────────────────┤
│ Salt length           │ 4 bytes  │ offset 8+X .. 11+X      │
│ Salt                  │ S bytes  │ offset 12+X .. 11+X+S   │
├────────────────────────────────────────────────────────────┤
│ Payload length        │ 4 bytes  │ offset 12+X+S .. 15+X+S │
│ Nonce                 │ 12 bytes │ offset 16+X+S .. 27+X+S │
│ Ciphertext + Tag      │ Y bytes  │ offset 28+X+S .. end    │
└────────────────────────────────────────────────────────────┘
```

---

### Wallet Header Fields

#### Magic (2 bytes)

Fixed sequence **`eQ`** (`0x65 0x51`) identifying an eQ wallet container.

#### Wallet Version (1 byte)

Wallet **container** format version.  
Current value: **`1`**

#### KDF ID (1 byte)

Identifies the key-derivation function. The encryption key is always derived with the algorithm named by this field (there is no override).

| ID | Algorithm | Parameter block size |
| -- | --------- | -------------------- |
| `1` | PBKDF2-HMAC-SHA512 (32-byte key) | 4 bytes |
| `2` | Argon2id (32-byte key) | 12 bytes |

#### KDF Parameter Length (4 bytes, LE)

Length `X` of the serialized KDF parameter block.

#### KDF Parameter Data (X bytes)

##### KDF ID 1 - PBKDF2

| Offset in block | Size | Field |
| --------------- | ---- | ----- |
| 0 | 4 | Iteration count (u32 LE), must be > 0 |

##### KDF ID 2 - Argon2id

| Offset in block | Size | Field |
| --------------- | ---- | ----- |
| 0 | 4 | Iterations / time cost `t` (u32 LE) |
| 4 | 4 | Memory cost in **KiB** `m` (u32 LE) |
| 8 | 4 | Parallelism `p` (u32 LE) |


#### Salt Length (4 bytes, LE)

Length `S` of the salt. Current implementation always uses **`S = 32`**.

#### Salt (S bytes)

Cryptographically random salt for the KDF.

#### Payload Length (4 bytes, LE)

Total length of the encrypted payload section:

```
payload_length = nonce_length + ciphertext_length + tag_length
               = 12 + ciphertext_length + 16
```

#### Nonce (12 bytes)

Random AES-256-GCM nonce, unique per encryption.

#### Ciphertext + Authentication Tag (Y bytes)

AES-256-GCM sealed plaintext (wallet payload) followed by the 16-byte authentication tag.  
`Y = payload_length - 12`.

---

# 2. Encrypted payload layout

## Version 1

Plaintext structure before AES-GCM encryption (`create_payload` / `parse_payload`):

```
┌───────────────────────────────────────────────────────────────┐
│ Payload version       │ 1 byte  │ offset 0                    │
├───────────────────────────────────────────────────────────────┤
│ Full entropy length   │ 4 bytes │ offset 1 .. 4               │
│ Full entropy data     │ E bytes │ offset 5 .. 5+E-1           │
├───────────────────────────────────────────────────────────────┤
│ Mnemonic dict length  │ 2 bytes │ offset 5+E .. 6+E           │
│ Mnemonic dict data    │ D bytes │ offset 7+E .. 6+E+D         │
├───────────────────────────────────────────────────────────────┤
│ Mnemonic pass length  │ 2 bytes │ offset 7+E+D .. 8+E+D       │
│ Mnemonic pass data    │ P bytes │ offset 9+E+D .. 8+E+D+P     │
├───────────────────────────────────────────────────────────────┤
│ BIP / purpose         │ 4 bytes │ offset 9+E+D+P .. 12+E+D+P  │
├───────────────────────────────────────────────────────────────┤
│ Last index            │ 4 bytes │ offset 13+E+D+P .. 16+E+D+P │
└───────────────────────────────────────────────────────────────┘
```

### Payload Field Descriptions

#### Payload Version (1 byte)

Payload structure version. Current value: **`1`**.  
Independent of the outer wallet version.

#### Full Entropy Length (4 bytes, LE) + Data (E bytes)

UTF-8 (or raw) full entropy string used as the root secret material.

#### Mnemonic Dictionary Length (2 bytes, LE) + Data (D bytes)

Language / word-list identifier (display name bytes).

#### Mnemonic Passphrase Length (2 bytes, LE) + Data (P bytes)

Optional BIP39 passphrase (may be empty).

#### BIP / purpose (4 bytes, LE)

Derivation purpose (e.g. BIP path purpose value stored by the wallet).

#### Last Index (4 bytes, LE)

Last derived address index; controls how many addresses to regenerate on open.


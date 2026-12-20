# Coin mapping

This is a manual try to map all coins and ultimately support them all.

# Sources

- [SatoshiLabs: slip-0044.md](https://github.com/satoshilabs/slips/blob/master/slip-0044.md)

# CSV structure

The data is stored as a CSV file with one row per coin.

## status

Status can be 0 or 1.

- **0** = Coin not available
- **1** = Coin supported by eQ wallet

## coin_index

The SLIP-0044 coin type number, used as `coin_type` in the BIP44 derivation path.

## coin_symbol

The ticker symbol of the coin.

## coin_name

The full name of the coin.

## key_derivation

The elliptic curve used for key derivation.

## hash

The hash function used for addresses and checksums.

## private_header

The version bytes for extended private keys (xprv-style). If empty then Bitcoin header will be used.

## public_header

The version bytes for extended public keys (xpub-style). If empty then Bitcoin header will be used.

## public_key_hash

The version byte for pay-to-public-key-hash (P2PKH) addresses.

## script_hash

The version byte for pay-to-script-hash (P2SH) addresses.

## wallet_import_format

The version byte for WIF-encoded private keys.

## evm

The EVM chain ID, if the coin is EVM-compatible.

- empty: no evm chain
- TRUE: coin is EVM compatible

## ucid

The CoinMarketCap ID for the coin. 



----



Future release:

## dead

A flag that marks a discontinued coin or no exchange support. An empty value means the coin is active.
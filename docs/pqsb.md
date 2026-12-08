# PQSB on SeedSigner (experimental)

SeedSigner as the hardware wallet of a SegWit PQSB lock ([Practical Quantum Safe Bitcoin](https://github.com/EspressoSystems/PQSB)).
Regtest-tested only; the derivation path is not a registered BIP 85 application. Not for real funds.

## What the device does

A SegWit PQSB lock ends with `<key> OP_CHECKSIG`, an ordinary ECDSA check. Its script is at 201 operations, the
limit, so nothing can be added to it. Here that key belongs to the device, and the lock is built from the device's seed:

* **Quantum attacker:** stopped by the PQSB puzzle. A forger's chance per try is under the level's bound.
* **Compromised host:** stopped by the device's signature, given only for outputs the user approves on the screen.

**If secp256k1 itself is weakened.** The second guarantee rests on secp256k1: the host gets the device's public key in
the lock response, so anyone who can solve secp256k1 discrete logarithms, by quantum or classical means, can forge
the device's signature. Bitcoin Core developers have proposed a cryptography upgrade in response to a claimed, not
yet confirmed, break of secp256k1 ([announcement](https://x.com/fanquake/status/2130074012592099826),
[design](https://delvingbitcoin.org/t/design-for-a-bitcoin-cryptography-upgrade/3338), 2026-12-07; it does not say
whether the break is classical or quantum). Were it real and classical:

* a compromised host could no longer be stopped by the screen alone. Until the user confirms a spend it still lacks
  the secrets and faces the PQSB bound like anyone else; once the secrets leave the device for a spend, it can search
  a redirect and sign it itself;
* the PQSB puzzle is unaffected: PQSB does not assume elliptic-curve discrete logarithms are hard (the PQSB
  repository's `docs/security.md`), so a stranger who sees the spend still faces the level's bound;
* the derivation (version 3) has no elliptic-curve key on its path, so no exported public key leads to the secrets.

So against a host compromise plus a weakened secp256k1 this device adds nothing beyond PQSB itself. The proposed
upgrade's own signatures (SHRINCS, hash-based) would be the lasting answer; PQSB is a stopgap under today's rules.

The spend needs a search, and the search needs the lock's secrets. So the device releases them for a spend the user
approved. The spend itself opens only 8 or 9 of the scalars (plus 4 or 6 markers), but the released seed gives all 79
or 88. So once the user confirms the release, that lock is left with only its ordinary signature, whether or not the
spend reaches the chain: a host with the seed and a quantum computer could spend it. Each lock is for one use, as PQSB
itself requires (`qsb2/p2wsh_pins.py`; "One use" in the PQSB repository's `docs/security.md`). The coin still moves
only with the device's signature.

The device keeps **no state**. Every secret is derived from the seed and (network, level, lock index), and the script is
rebuilt from them for each request. A host cannot make it sign for another script.

## Derivation (version 3)

```
seed        = the 64-byte BIP 39 seed (mnemonic and passphrase through PBKDF2), what BIP 32 starts from
root32      = HMAC-SHA512(key "pqsb-segwit/v3/root", seed)[:32]
lock32      = HMAC-SHA256(root32, "pqsb-segwit/v3/lock" || net (1) || level code (4, big-endian) || lock index (4, BE))
              net: 0 mainnet, 1 test networks; level code: level (+1000 for regtest test limits)
scalar_seed = HMAC-SHA256(lock32, "pqsb-segwit/v3/scalars")    the host gets this for a confirmed spend
key_seed    = HMAC-SHA256(lock32, "pqsb-segwit/v3/key")        never leaves the device
```

The specification is shared with the Jade port: its `docs/pqsb.md`, section "Derivation (version 3)" (jianmliu/Jade,
branch `pqsb`). Its six test vectors are also in `tests/test_pqsb.py`.

**Why not BIP 32 (version 2).** Version 2 took root32 from the hardened BIP 32 path
`m/83696968'/9000'/<net>'/<level code>'/<lock index>'`. Hardening stops a child key from giving its parent, not a
parent key from giving its children. A root extended public key holds the master public key and the chain code; a
quantum computer that solves the master key then derives every child, hardened or not. Wallets export such keys, so
version 2 put every lock's secrets one discrete logarithm away. Version 3 has no elliptic-curve key on the path, so no
exported public key leads to it. Every lock (address, public key, fingerprint) differs from version 2's.

`scalars_from_seed(scalar_seed)` draws, from the stream HMAC-SHA512(scalar_seed, "pqsb-segwit/v3/scalars" || counter):

1. the order of the cells;
2. the N scalars, one per cell of L < s ≤ (q − 1)/2, neighbours more than 2L apart, each with over 2^200 values.

These are the rules of `qsb2`'s `p2wsh.Lock.generate`. The ordinary key is 1 + a draw below q − 1 from key_seed's
stream (label "pqsb-segwit/v3/key").

The two branches are independent. The scalar seed tells the host exactly what the scalars would (this lock's scalars)
and nothing of the key, the seed or another lock, so a spend's secrets are 32 bytes. The derivation is one way: the
ordinary key, which a quantum computer can recover once a spend shows it, gives nothing of the seed. Version 1 drew
the scalars and the key from one stream, so it had to send all N scalars, about 2.5 kB.

## Messages

The host's **requests** are JSON objects with `"pqsb": 2` and a `type`, as UR `bytes` animated QR codes
(`UrBytesQrEncoder`). The host's screen is large, so a few frames are easy to scan. The device's **responses** are
each one static QR of text (below): its screen is 240×240, the hard direction for a camera.

| Request (host → device) | Fields | Response (device → host), one static QR |
|---|---|---|
| `lock-request` | network, level, index, test | `lock`: address, pub, fingerprint (first 8 hex digits of SHA256(script)) |
| `spend-request` | network, level, index, test, outpoint, amount, outputs `[[sats, address], …]` | `secrets`: the lock's scalar seed, after the user approves |
| `sign-request` | `spend-request` fields + version, locktime, sequence | `signature`: DER + SIGHASH_ALL over the BIP 143 digest of the last check, after the user approves again |

The device refuses:

* an address of another network, an output under 330 sats, more than 8 outputs, or outputs over the coin;
* test limits off regtest, and an unknown level;
* a request for another network than the setting.

A wrong `amount` only yields an invalid signature, since BIP 143 signs it.

**The responses as text.** Each is `PQSB:` + unpadded base32 of a binary body, big-endian, all in QR's alphanumeric set:

```
version 2 | "L" | network | level | test | lock index (4) | public key (33) | P2WSH program, SHA256(script) (32)
version 2 | "S" | network | level | test | lock index (4) | outpoint txid (32, as displayed) | vout (4) | scalar seed (32)
version 2 | "G" | outpoint txid (32) | vout (4) | r (32) | s (32)
network: 0 main, 1 test, 2 signet, 3 regtest
```

| Response | Characters | Before (UR parts at the default medium density) |
|---|---|---|
| lock | 124 | 9 |
| secrets | 129 | 87 (79 scalars as JSON) |
| signature | 169 | 9 |

Each fits one frame at any density. On decode, `decode()` rebuilds the same dict as the JSON form:

* the lock's address comes from the program and the network, and its fingerprint from the program's first 4 bytes;
* the signature is re-encoded as strict DER + SIGHASH_ALL.

`DecodeQR` reads these as `QRType.PQSB__TEXT`. The decoder refuses:

* a wrong length, version or type;
* an unknown network or level, or a test flag other than 0 or 1;
* a public key off the curve, and r or s outside 1 … q − 1;
* text that is not base32, and responses sent as JSON.

## Views

A request is scanned from **Scan** on the main menu (`views/pqsb_views.py`):

```
lock-request   select seed → lock (level, index, fingerprint, address ends) → lock QR
spend-request  select seed → each output → coin and fee (warning above 10%) → "Secrets will leave" → secrets QR
sign-request   select seed → each output → coin and fee → Sign → signature QR
```

The response is computed inside the QR view from the request and the seed, never passed as a view argument. View
arguments are logged and kept in the back stack, and the secrets must be in neither: a test checks the DEBUG log.

## Code

| Path | What |
|---|---|
| `src/seedsigner/pqsb/script.py` | the lock script from its public parts, operation count, BIP 143 digest |
| `src/seedsigner/pqsb/device.py` | derivation, messages and their checks, responses |
| `src/seedsigner/views/pqsb_views.py` | the views |
| `models/decode_qr.py`, `models/qr_type.py`, `models/encode_qr.py`, `views/scan_views.py` | `is_pqsb`/`get_pqsb_message`, `QRType.PQSB__TEXT` and its decoder, `UrBytesQrEncoder`, the scan route (+60 lines) |
| `tests/test_pqsb.py`, `tests/test_flows_pqsb.py` | 33 unit tests, 9 flow tests |
| `tests/screenshot_generator/generator.py` | a "PQSB Views" section |

`tests/test_pqsb.py` also checks this code against `qsb2`, the PQSB repository's implementation, when that repository
is cloned beside this one as `../PQSB` (or `PQSB_APP` points at its `implementation-app`):

* the same script, address and separators from the same secrets, at levels 64, 80, 95 and test limits;
* the secrets pass `qsb2`'s key-generation checks;
* the same digest;
* a signature that `qsb2` verifies.

## End to end on regtest

The PQSB repository's `implementation-app/experiments/seedsigner_host.py` is the host. It drives this code through the
QR codec in both directions, leaving out only the camera, the screen and the buttons. It then funds, searches, signs
and mines on regtest. See that folder's README.

## Limits

* No real-device run yet (no Pi Zero here).
* The host's requests still animate, 3 to 11 UR parts at the default medium density; they are shown on the host's
  large screen.
* Stateless signing means the screen is the only guard. The device signs whatever outputs the user approves at the
  sign step, so the user has to check the address there.
* SegWit PQSB only; Legacy PQSB (bare script, legacy digest, ~11 kB of secrets) is not done.
* The message format's version stays 2: derivation v3 changed no field. A host and a device must use the same
  derivation; a version 2 host gets other locks from a version 3 device, and no check catches the mismatch before
  funding. Locks funded under version 2 cannot be spent with this code.
* The derivation and the message format are this prototype's own, not reviewed or standardized. The PQSB repository
  has no license file, so `seedsigner/pqsb` is a separate implementation, checked against `qsb2` by the tests.

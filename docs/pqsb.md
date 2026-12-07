# PQSB on SeedSigner (experimental)

SeedSigner as the hardware wallet of a SegWit PQSB lock ([Practical Quantum Safe Bitcoin](https://github.com/EspressoSystems/PQSB)).
Regtest-tested only; the derivation path is not a registered BIP 85 application. Not for real funds.

## What the device does

A SegWit PQSB lock ends with `<key> OP_CHECKSIG`, an ordinary ECDSA check. Its script is at 201 operations, the
limit, so nothing can be added to it. Here that key belongs to the device, and the lock is built from the device's seed:

* **Quantum attacker:** stopped by the PQSB puzzle. A forger's chance per try is under the level's bound.
* **Compromised host:** stopped by the device's signature, given only for outputs the user approves on the screen.

The spend needs a search, and the search needs the lock's secrets. So the device releases them for a spend the user
approved; the spend publishes them on chain anyway. The coin still moves only with the device's signature.

The device keeps **no state**. Every secret is derived from the seed and (network, level, lock index), and the script is
rebuilt from them for each request. A host cannot make it sign for another script.

## Derivation (version 2)

```
root32      = BIP 32 private key at m/83696968'/9000'/<net>'/<level code>'/<lock index>'
              net: 0 mainnet, 1 test networks; level code: level (+1000 for regtest test limits)
scalar_seed = HMAC-SHA256(root32, "pqsb-segwit/v2/scalars")    the host gets this for a confirmed spend
key_seed    = HMAC-SHA256(root32, "pqsb-segwit/v2/key")        never leaves the device
```

`scalars_from_seed(scalar_seed)` draws, from the stream HMAC-SHA512(scalar_seed, label || counter):

1. the order of the cells;
2. the N scalars, one per cell of L < s ≤ (q − 1)/2, neighbours more than 2L apart, each with over 2^200 values.

These are the rules of `qsb2`'s `p2wsh.Lock.generate`. The ordinary key is 1 + a draw below q − 1 from key_seed's
stream.

The two branches are independent. The scalar seed tells the host exactly what the scalars would (this lock's scalars)
and nothing of the key, the seed or another lock, so a spend's secrets are 32 bytes. The derivation is one way: the
ordinary key, which a quantum computer can recover once a spend shows it, gives nothing of the seed. Version 1 drew
the scalars and the key from one stream, so it had to send all N scalars, about 2.5 kB.

## Messages

UR `bytes` animated QR codes (`UrBytesQrEncoder`, `DecodeQR.is_pqsb`) carry the messages. Each is a JSON object with
`"pqsb": 2` and a `type`, except `secrets`, which is one static QR of text (below):

| Request (host → device) | Fields | Response (device → host) |
|---|---|---|
| `lock-request` | network, level, index, test | `lock`: address, pub, fingerprint (first 8 hex digits of SHA256(script)) |
| `spend-request` | network, level, index, test, outpoint, amount, outputs `[[sats, address], …]` | `secrets` (static text QR): the lock's scalar seed, after the user approves |
| `sign-request` | `spend-request` fields + version, locktime, sequence | `signature`: DER + SIGHASH_ALL over the BIP 143 digest of the last check, after the user approves again |

The device refuses:

* an address of another network, an output under 330 sats, more than 8 outputs, or outputs over the coin;
* test limits off regtest, and an unknown level;
* a request for another network than the setting.

A wrong `amount` only yields an invalid signature, since BIP 143 signs it.

**The secrets message** is one static QR of text: `PQSB:` + base32 (unpadded) of 77 bytes, big-endian:

```
version 2 | "S" | network (0 main, 1 test, 2 signet, 3 regtest) | level | test (0/1)
          | lock index (4) | outpoint txid (32, as displayed) | vout (4) | scalar seed (32)
```

The text is 129 characters, all in QR's alphanumeric set, so it fits one frame at any density.

* Before: 79 scalars as JSON (5.2 kB, 87 UR parts at the default medium density), then in binary (2.6 kB, 22 parts at
  high density).
* `DecodeQR` reads it as `QRType.PQSB__TEXT`.
* The decoder refuses a wrong length, version, type, network, level or test flag, text that is not base32, and secrets
  sent as JSON.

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
| `tests/test_pqsb.py`, `tests/test_flows_pqsb.py` | 25 unit tests, 9 flow tests |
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
* At the default medium density the other device responses still animate: `lock` (255 B) and `signature` (260 B) take 9
  UR parts each, and requests 3 to 11. As static text, `lock` and `signature` would also fit one frame.
* Stateless signing means the screen is the only guard. The device signs whatever outputs the user approves at the
  sign step, so the user has to check the address there.
* SegWit PQSB only; Legacy PQSB (bare script, legacy digest, ~11 kB of secrets) is not done.
* The derivation and the message format are this prototype's own, not reviewed or standardized. The PQSB repository
  has no license file, so `seedsigner/pqsb` is a separate implementation, checked against `qsb2` by the tests.

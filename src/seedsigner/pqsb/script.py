"""SegWit PQSB's lock script, rebuilt from its public parts, and the BIP 143 digest its last check signs.

The script is the P2WSH lock with pins of the PQSB repository (qsb2/p2wsh_pins.py, docs/pins.md): N commitments
C_j = HASH160(Sigma_j), Sigma_j = (r, s_j) in strict DER with type ALL; h positions, the first k pinned; the four
signature checks of each position with an OP_CODESEPARATOR between its two digests; and `<key> OP_CHECKSIG` at the
end, the check this device signs. The tests hold this module against qsb2 byte for byte.
"""
import hashlib
import struct

N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141     # secp256k1's group order
R_X = 0x3b78ce563f89a0ed9414f5aa28ad0d96d6795f9c63                          # r of every opening: X((q + 1) / 2 * G)

# level: (lengths of T by position, commitments, pinned positions), as qsb2.p2wsh_pins.LEVELS
LEVELS = {
    64: ((58,) + (59,) * 8, 79, 4),
    72: ((57,) + (59,) * 8, 79, 4),
    80: ((56,) + (59,) * 8, 79, 4),
    87: ((55,) + (59,) * 7, 88, 6),
    88: ((55,) + (59,) * 8, 79, 4),
    95: ((55, 58) + (59,) * 6, 88, 6),
}
TEST_LENGTH = 59        # every position at 59 bytes: a spend in a few hundred tries and almost no security (regtest only)

OP_0, OP_1, OP_PUSHDATA1, OP_PUSHDATA2 = 0x00, 0x51, 0x4c, 0x4d
OP_DROP, OP_2DROP, OP_OVER, OP_PICK, OP_ROLL, OP_SIZE = 0x75, 0x6d, 0x78, 0x79, 0x7a, 0x82
OP_EQUALVERIFY, OP_ADD, OP_RIPEMD160, OP_HASH160 = 0x88, 0x93, 0xa6, 0xa9
OP_CODESEPARATOR, OP_CHECKSIG, OP_CHECKSIGVERIFY = 0xab, 0xac, 0xad


def layout(level: int, test: bool = False):
    """(lengths, commitments, pins) of a level; test=True puts every position at TEST_LENGTH."""
    if level not in LEVELS: raise ValueError(f"unknown level {level}")
    lengths, n, k = LEVELS[level]
    return ((TEST_LENGTH,) * len(lengths) if test else lengths), n, k


def window(D: int) -> int:
    """L: T = (r, u) has exactly D bytes when u <= L (and u is long enough), with D - 28 bytes for u."""
    return (1 << (8 * (D - 28) - 1)) - 1


# ---- encodings
def hash160(b: bytes) -> bytes:
    return hashlib.new("ripemd160", hashlib.sha256(b).digest()).digest()


def sha256d(b: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


def der_int(v: int) -> bytes:
    b = v.to_bytes((v.bit_length() + 7) // 8 or 1, "big")
    return b"\x00" + b if b[0] & 0x80 else b


def der(r: int, s: int, hashtype: int = 1) -> bytes:
    a, b = der_int(r), der_int(s)
    body = b"\x02" + bytes([len(a)]) + a + b"\x02" + bytes([len(b)]) + b
    return b"\x30" + bytes([len(body)]) + body + bytes([hashtype])


def opening(s: int) -> bytes:
    """Sigma = (r, s): the opening of a commitment."""
    return der(R_X, s)


def push(data: bytes) -> bytes:
    n = len(data)
    if n == 0: return bytes([OP_0])
    if n <= 75: return bytes([n]) + data
    if n <= 255: return bytes([OP_PUSHDATA1, n]) + data
    if n <= 520: return bytes([OP_PUSHDATA2]) + n.to_bytes(2, "little") + data
    raise ValueError("a push of more than 520 bytes")


def encode_num(v: int) -> bytes:
    if v == 0: return b""
    out, a = bytearray(), abs(v)
    while a:
        out.append(a & 0xff); a >>= 8
    if out[-1] & 0x80: out.append(0x80 if v < 0 else 0)
    elif v < 0: out[-1] |= 0x80
    return bytes(out)


def num(v: int) -> bytes:
    if v == 0: return bytes([OP_0])
    if 1 <= v <= 16: return bytes([OP_1 + v - 1])
    return push(encode_num(v))


def ops(script: bytes):
    """(opcode, item bytes) for each item of a script."""
    i = 0
    while i < len(script):
        o = script[i]; j = i + 1
        if 1 <= o <= 0x4b: j += o
        elif o == OP_PUSHDATA1: j += 1 + script[i + 1]
        elif o == OP_PUSHDATA2: j += 2 + int.from_bytes(script[i + 1:i + 3], "little")
        elif o == 0x4e: j += 4 + int.from_bytes(script[i + 1:i + 5], "little")
        if j > len(script): raise ValueError("a push runs past the end of the script")
        yield o, script[i:j]
        i = j


def count_ops(script: bytes) -> int:
    """Operations counted for the 201 limit (no OP_CHECKMULTISIG here)."""
    return sum(1 for o, _ in ops(script) if o > 0x60)


def separators_after(script: bytes):
    out, at = [], 0
    for o, item in ops(script):
        at += len(item)
        if o == OP_CODESEPARATOR: out.append(at)
    return out


# ---- the lock script
def script_of(coms, pub: bytes, lengths, k: int) -> bytes:
    """The lock script from its public parts: commitments C_1 .. C_n, the device's key, T's length at each position,
    and k pinned positions. Witness under the pool, bottom first: the ordinary signature, then for each position, the
    last first, [tag] T A opening B index."""
    n, h = len(coms), len(lengths)
    below = []
    for i in reversed(range(h)):
        below += [("tag", i)] if i < k else []
        below += [("T", i), ("A", i), ("H", i), ("B", i), ("idx", i)]
    pool, top = n, 0
    depth = lambda label: top + pool + len(below) - 1 - below.index(label)
    s = bytearray()
    for j in range(n, 0, -1): s += push(coms[j - 1])                       # C_n first, C_1 on top
    for i in range(h):
        if i < k: s += num(depth(("idx", i))) + bytes([OP_PICK])
        else: s += num(depth(("idx", i))) + bytes([OP_ROLL]); below.remove(("idx", i))
        s += bytes([OP_ROLL]); pool -= 1; top = 1                            # this position's commitment
        s += num(depth(("H", i))) + bytes([OP_PICK, OP_HASH160, OP_EQUALVERIFY]); top = 0
        if i < k:
            s += num(depth(("idx", i))) + bytes([OP_ROLL]); below.remove(("idx", i))
            if i: s += num(i) + bytes([OP_ADD])
            s += bytes([OP_ROLL]); pool -= 1; top = 1                        # the pin's commitment
            s += num(depth(("tag", i))) + bytes([OP_ROLL, OP_RIPEMD160, OP_EQUALVERIFY]); below.remove(("tag", i)); top = 0
    s += bytes([OP_2DROP]) * (pool // 2) + bytes([OP_DROP]) * (pool % 2)
    for i in range(h):
        s += bytes([OP_OVER]) + num(3) + bytes([OP_PICK, OP_CHECKSIGVERIFY])
        s += num(3) + bytes([OP_PICK, OP_SIZE]) + num(lengths[i]) + bytes([OP_EQUALVERIFY, OP_OVER, OP_CHECKSIGVERIFY])
        s += bytes([OP_CODESEPARATOR, OP_CHECKSIGVERIFY, OP_CHECKSIGVERIFY])
    return bytes(s + push(pub) + bytes([OP_CHECKSIG]))


def p2wsh_script_pubkey(script: bytes) -> bytes:
    return b"\x00\x20" + hashlib.sha256(script).digest()


def last_script_code(script: bytes) -> bytes:
    """The script code of the last check, `<key> OP_CHECKSIG`: the script after its last OP_CODESEPARATOR."""
    seps = separators_after(script)
    return script[seps[-1]:] if seps else script


# ---- the BIP 143 digest of a one-input spend, type ALL
def varint(n: int) -> bytes:
    if n < 0xfd: return bytes([n])
    if n <= 0xffff: return b"\xfd" + struct.pack("<H", n)
    if n <= 0xffffffff: return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


def outpoint_bytes(txid: str, vout: int) -> bytes:
    return bytes.fromhex(txid)[::-1] + struct.pack("<I", vout)


def outputs_bytes(outputs) -> bytes:
    return b"".join(struct.pack("<q", v) + varint(len(spk)) + spk for v, spk in outputs)


def bip143_digest(version: int, txid: str, vout: int, sequence: int, outputs, locktime: int, script_code: bytes,
                  amount: int) -> bytes:
    """The digest of input 0 of a transaction with that one input."""
    op = outpoint_bytes(txid, vout)
    pre = (struct.pack("<i", version) + sha256d(op) + sha256d(struct.pack("<I", sequence)) + op
           + varint(len(script_code)) + script_code + struct.pack("<qI", amount, sequence)
           + sha256d(outputs_bytes(outputs)) + struct.pack("<II", locktime, 1))
    return sha256d(pre)


def parse_der(sig: bytes):
    """(r, s) of a strict DER signature with no type byte, or None."""
    try:
        if sig[0] != 0x30 or sig[1] != len(sig) - 2 or sig[2] != 2: return None
        lr = sig[3]; r = sig[4:4 + lr]
        if sig[4 + lr] != 2: return None
        ls = sig[5 + lr]; s = sig[6 + lr:6 + lr + ls]
        if 6 + lr + ls != len(sig): return None
        for x in (r, s):
            if not x or x[0] & 0x80 or (len(x) > 1 and x[0] == 0 and not x[1] & 0x80): return None
        return int.from_bytes(r, "big"), int.from_bytes(s, "big")
    except IndexError:
        return None

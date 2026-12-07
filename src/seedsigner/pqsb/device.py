"""The device side of SegWit PQSB: derivation, the request messages, their checks, and the signature.

Derivation, version 3 (experimental; spec: the Jade port's docs/pqsb.md, "Derivation (version 3)"):
    seed        = the 64-byte BIP 39 seed (mnemonic + passphrase through PBKDF2), the bytes BIP 32 starts from
    root32      = HMAC-SHA512("pqsb-segwit/v3/root", seed)[:32]
    lock32      = HMAC-SHA256(root32, "pqsb-segwit/v3/lock" || net (1 byte) || level code (4 bytes BE) || index (4 BE))
                  net 0 for mainnet, 1 for the test networks; level code = level, + 1000 for regtest test limits
    scalar_seed = HMAC-SHA256(lock32, "pqsb-segwit/v3/scalars")      -- what the host gets for a confirmed spend
    key_seed    = HMAC-SHA256(lock32, "pqsb-segwit/v3/key")          -- never leaves the device
    scalars_from_seed(scalar_seed): a stream HMAC-SHA512(scalar_seed, label || counter) draws the cell order and the N
    scalars by the rules of qsb2's p2wsh.Lock.generate: one cell of L < s <= (q - 1) / 2 per scalar, neighbours more
    than 2L apart, over 2^200 values each. The ordinary key is 1 + (a draw below q - 1) from key_seed's stream.
No elliptic-curve key lies on this path, unlike version 2's BIP 32 path: an extended public key the wallet exports
(and a quantum attacker who solves its key) leads nowhere near a lock's secrets.
The two branches are independent: the scalar seed gives the lock's scalars, as the scalars themselves would, and
nothing of the key, the seed or another lock. So a spend's secrets are 32 bytes, one static QR.

The host's requests are JSON objects with "pqsb": 2 and a "type", carried as UR bytes QR codes; the device's
responses are each one static QR of text, "PQSB:" + base32 (see _encode_text):
    lock-request   {network, level, index, test}                                -> lock
    spend-request  {network, level, index, test, outpoint, amount, outputs}     -> secrets, after the user confirms
    sign-request   spend-request + {version, locktime, sequence}                -> signature, after the user confirms
outputs: [[sats, address], ...]. amount: the sats of the lock's coin; a wrong amount only makes the signature invalid,
since BIP 143 signs it.
"""
import base64
import hashlib
import hmac
import json
import re
from dataclasses import dataclass, field
from typing import List, Tuple

from embit import ec
from embit.networks import NETWORKS
from embit.script import Script, address_to_scriptpubkey

from . import script as S

NETWORK_INDEX = {"main": 0, "test": 1, "signet": 1, "regtest": 1}
PROTOCOL = 2
LABEL_ROOT, LABEL_LOCK = b"pqsb-segwit/v3/root", b"pqsb-segwit/v3/lock"
LABEL_SCALARS, LABEL_KEY = b"pqsb-segwit/v3/scalars", b"pqsb-segwit/v3/key"
TYPES = ("lock-request", "lock", "spend-request", "secrets", "sign-request", "signature")
MAX_INDEX = (1 << 31) - 1


class PQSBError(ValueError):
    """A request the device refuses; the message says why, for the screen."""


# ---- derivation
class Stream:
    """HMAC-SHA512(seed, label || counter), read as bytes; uniform integers by rejection."""

    def __init__(self, seed: bytes, label: bytes):
        self.seed, self.label, self.ctr, self.buf = seed, label, 0, b""

    def bytes(self, n: int) -> bytes:
        while len(self.buf) < n:
            self.buf += hmac.new(self.seed, self.label + self.ctr.to_bytes(8, "big"), hashlib.sha512).digest()
            self.ctr += 1
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def below(self, m: int) -> int:
        k = (m.bit_length() + 7) // 8 + 8
        lim = (1 << (8 * k)) // m * m
        while True:
            v = int.from_bytes(self.bytes(k), "big")
            if v < lim: return v % m

    def shuffle(self, xs: list):
        for i in range(len(xs) - 1, 0, -1):
            j = self.below(i + 1); xs[i], xs[j] = xs[j], xs[i]


@dataclass(frozen=True)
class Params:
    network: str
    level: int
    index: int
    test: bool = False

    def __post_init__(self):
        if self.network not in NETWORK_INDEX: raise PQSBError(f"unknown network {self.network!r}")
        if self.level not in S.LEVELS: raise PQSBError(f"unknown level {self.level!r}")
        if not isinstance(self.index, int) or not 0 <= self.index <= MAX_INDEX: raise PQSBError("lock index out of range")
        if self.test and self.network != "regtest": raise PQSBError("test limits are for regtest only")

    @property
    def level_code(self) -> int:
        return self.level + (1000 if self.test else 0)


def lock_roots(seed_bytes: bytes, p: Params) -> Tuple[bytes, bytes]:
    """(root32, lock32): the wallet's PQSB root, straight from the BIP 39 seed, and the lock's own key."""
    root32 = hmac.new(LABEL_ROOT, seed_bytes, hashlib.sha512).digest()[:32]
    msg = LABEL_LOCK + bytes([NETWORK_INDEX[p.network]]) + p.level_code.to_bytes(4, "big") + p.index.to_bytes(4, "big")
    return root32, hmac.new(root32, msg, hashlib.sha256).digest()


def lock_seeds(seed_bytes: bytes, p: Params) -> Tuple[bytes, bytes]:
    """(scalar_seed, key_seed) of a lock: two independent branches of its lock32."""
    _, lock32 = lock_roots(seed_bytes, p)
    return (hmac.new(lock32, LABEL_SCALARS, hashlib.sha256).digest(),
            hmac.new(lock32, LABEL_KEY, hashlib.sha256).digest())


def scalars_from_seed(scalar_seed: bytes, level: int, test: bool = False) -> List[int]:
    """The N scalars of a lock from its scalar seed. The host runs this too, on the seed of a confirmed spend."""
    st = Stream(scalar_seed, LABEL_SCALARS)
    lengths, n, _ = S.layout(level, test)
    L = S.window(max(lengths))
    lo, hi = L + 1, (S.N - 1) // 2 - L
    width = (hi - lo + 1) // n
    spread = width - 2 * L - 1
    assert spread >= 1 << 200
    cells = list(range(n)); st.shuffle(cells)
    return [lo + c * width + st.below(spread) for c in cells]


def key_from_seed(key_seed: bytes) -> int:
    return 1 + Stream(key_seed, LABEL_KEY).below(S.N - 1)


@dataclass
class Lock:
    params: Params
    scalar_seed: bytes = field(repr=False)
    key: int = field(repr=False)

    @classmethod
    def from_seed(cls, seed_bytes: bytes, p: Params) -> "Lock":
        scalar_seed, key_seed = lock_seeds(seed_bytes, p)
        return cls(p, scalar_seed, key_from_seed(key_seed))

    def __post_init__(self):
        lengths, n, k = S.layout(self.params.level, self.params.test)
        self.scalars = scalars_from_seed(self.scalar_seed, self.params.level, self.params.test)
        self.pub = ec.PrivateKey(self.key.to_bytes(32, "big")).get_public_key().sec()
        coms = [S.hash160(S.opening(s)) for s in self.scalars]
        self.script = S.script_of(coms, self.pub, lengths, k)
        self.script_pubkey = S.p2wsh_script_pubkey(self.script)
        self.address = Script(self.script_pubkey).address(NETWORKS[self.params.network])

    @property
    def fingerprint(self) -> str:
        """Eight hex digits of SHA256(script): what the host and the device both show for a lock."""
        return hashlib.sha256(self.script).hexdigest()[:8]


# ---- messages
# The device's responses are each one static QR of text: "PQSB:" + base32 (no padding) of a binary body, all in QR's
# alphanumeric set, so one frame at any density. Big-endian; every body starts with version 2 | type byte:
#   "L" lock       network | level | test | lock index (4) | public key (33) | witness program, SHA256(script) (32)
#                  74 bytes, 124 characters. The address and the fingerprint (the program's first 4 bytes) follow.
#   "S" secrets    network | level | test | lock index (4) | outpoint txid (32, as displayed) | vout (4)
#                  | scalar seed (32)                                    77 bytes, 129 characters
#   "G" signature  outpoint txid (32) | vout (4) | r (32) | s (32)       102 bytes, 169 characters; DER + ALL on decode
# network: 0 main, 1 test, 2 signet, 3 regtest. The requests stay JSON in UR bytes: the host's screen is large.
TEXT_PREFIX = "PQSB:"
BIN_NETWORKS = ("main", "test", "signet", "regtest")
TEXT_TYPES = {"lock": b"L", "secrets": b"S", "signature": b"G"}
_TEXT_LEN = {b"L": 2 + 7 + 33 + 32, b"S": 2 + 7 + 36 + 32, b"G": 2 + 36 + 64}


def _lock_params(msg: dict) -> bytes:
    return bytes([BIN_NETWORKS.index(msg["network"]), msg["level"], 1 if msg.get("test") else 0]) + msg["index"].to_bytes(4, "big")


def _outpoint(msg: dict) -> bytes:
    txid, vout = msg["outpoint"].split(":")
    return bytes.fromhex(txid) + int(vout).to_bytes(4, "big")


def _encode_text(msg: dict) -> bytes:
    kind = TEXT_TYPES[msg["type"]]
    if kind == b"L":
        program = address_to_scriptpubkey(msg["address"]).data[2:]             # the 32-byte P2WSH program
        body = _lock_params(msg) + bytes.fromhex(msg["pub"]) + program
    elif kind == b"S":
        body = _lock_params(msg) + _outpoint(msg) + bytes.fromhex(msg["scalar_seed"])
    else:
        r, s = S.parse_der(bytes.fromhex(msg["sig"])[:-1])
        body = _outpoint(msg) + r.to_bytes(32, "big") + s.to_bytes(32, "big")
    raw = bytes([PROTOCOL]) + kind + body
    return (TEXT_PREFIX + base64.b32encode(raw).decode().rstrip("=")).encode()


def _decode_text(text: str) -> dict:
    body = text[len(TEXT_PREFIX):]
    try:
        raw = base64.b32decode(body + "=" * (-len(body) % 8))
    except (ValueError, base64.binascii.Error):
        raise PQSBError("not a PQSB message")
    kind = raw[1:2]
    if len(raw) < 2 or raw[0] != PROTOCOL or kind not in _TEXT_LEN or len(raw) != _TEXT_LEN[kind]:
        raise PQSBError(f"not a PQSB message of version {PROTOCOL}")
    if kind in (b"L", b"S"):
        if raw[2] >= len(BIN_NETWORKS) or raw[4] > 1: raise PQSBError(f"not a PQSB message of version {PROTOCOL}")
        msg = dict(pqsb=PROTOCOL, network=BIN_NETWORKS[raw[2]], level=raw[3], test=bool(raw[4]),
                   index=int.from_bytes(raw[5:9], "big"))
        p = _params(msg)                                       # a known network and level, a valid index
        if kind == b"L":
            pub, program = raw[9:42], raw[42:74]
            try: ec.PublicKey.parse(pub)
            except Exception: raise PQSBError("not a public key")
            return dict(msg, type="lock", pub=pub.hex(), fingerprint=program[:4].hex(),
                        address=Script(b"\x00\x20" + program).address(NETWORKS[p.network]))
        return dict(msg, type="secrets", outpoint=f"{raw[9:41].hex()}:{int.from_bytes(raw[41:45], 'big')}",
                    scalar_seed=raw[45:77].hex())
    r, s = int.from_bytes(raw[38:70], "big"), int.from_bytes(raw[70:102], "big")
    if not (0 < r < S.N and 0 < s < S.N): raise PQSBError("not a signature")
    return dict(pqsb=PROTOCOL, type="signature", outpoint=f"{raw[2:34].hex()}:{int.from_bytes(raw[34:38], 'big')}",
                sig=S.der(r, s).hex())


def encode(msg: dict) -> bytes:
    """JSON for the host's requests; the text of one static QR for the device's responses (see above)."""
    if msg.get("type") in TEXT_TYPES: return _encode_text(msg)
    return json.dumps(dict(msg, pqsb=PROTOCOL), sort_keys=True, separators=(",", ":")).encode()


def decode(raw) -> dict:
    """A message, or PQSBError. Accepts bytes or str."""
    if isinstance(raw, (bytes, bytearray)):
        try: raw = raw.decode()
        except UnicodeDecodeError: raise PQSBError("not a PQSB message")
    if raw.startswith(TEXT_PREFIX):
        return _decode_text(raw)
    try:
        msg = json.loads(raw)
    except ValueError:
        raise PQSBError("not a PQSB message")
    if not isinstance(msg, dict) or msg.get("pqsb") != PROTOCOL or msg.get("type") not in TYPES or msg.get("type") in TEXT_TYPES:
        raise PQSBError(f"not a PQSB message of version {PROTOCOL}")
    return msg


def is_pqsb(raw) -> bool:
    try: decode(raw); return True
    except PQSBError: return False


def _params(msg: dict) -> Params:
    try:
        return Params(msg["network"], msg["level"], msg["index"], bool(msg.get("test", False)))
    except KeyError as e:
        raise PQSBError(f"missing {e.args[0]}")


def _int(msg, key, lo, hi):
    v = msg.get(key)
    if not isinstance(v, int) or isinstance(v, bool) or not lo <= v <= hi: raise PQSBError(f"bad {key}")
    return v


@dataclass
class Spend:
    """A checked spend-request or sign-request: what the device shows before it acts."""
    lock: Lock
    txid: str
    vout: int
    amount: int
    outputs: List[Tuple[int, str, bytes]]          # (sats, address, scriptPubKey)

    @property
    def fee(self) -> int:
        return self.amount - sum(v for v, _, _ in self.outputs)


def check_spend(seed_bytes: bytes, msg: dict) -> Spend:
    if msg.get("type") not in ("spend-request", "sign-request"): raise PQSBError("not a spend request")
    p = _params(msg)
    m = re.fullmatch(r"([0-9a-f]{64}):(\d{1,6})", str(msg.get("outpoint", "")))
    if not m: raise PQSBError("bad outpoint")
    amount = _int(msg, "amount", 1, 21_000_000 * 10**8)
    outs = msg.get("outputs")
    if not isinstance(outs, list) or not 1 <= len(outs) <= 8: raise PQSBError("one to eight outputs")
    checked = []
    for o in outs:
        if not (isinstance(o, list) and len(o) == 2 and isinstance(o[0], int) and not isinstance(o[0], bool)
                and isinstance(o[1], str)):
            raise PQSBError("an output is [sats, address]")
        sats, addr = o
        if sats < 330: raise PQSBError("an output under 330 sats")
        try:
            spk = address_to_scriptpubkey(addr).data
            if Script(spk).address(NETWORKS[p.network]) != addr: raise ValueError
        except Exception:
            raise PQSBError(f"an address not of {p.network}")
        checked.append((sats, addr, spk))
    lock = Lock.from_seed(seed_bytes, p)
    sp = Spend(lock, m[1], int(m[2]), amount, checked)
    if sp.fee < 0: raise PQSBError("the outputs pay more than the coin holds")
    return sp


def lock_response(seed_bytes: bytes, msg: dict) -> dict:
    if msg.get("type") != "lock-request": raise PQSBError("not a lock request")
    lock = Lock.from_seed(seed_bytes, _params(msg))
    p = lock.params
    return dict(type="lock", network=p.network, level=p.level, index=p.index, test=p.test, address=lock.address,
                pub=lock.pub.hex(), fingerprint=lock.fingerprint)


def secrets_response(sp: Spend) -> dict:
    """The scalar seed, from which the host draws the scalars for its search (scalars_from_seed). Only after the
    user confirmed sp on the screen."""
    p = sp.lock.params
    return dict(type="secrets", network=p.network, level=p.level, index=p.index, test=p.test,
                outpoint=f"{sp.txid}:{sp.vout}", scalar_seed=sp.lock.scalar_seed.hex())


def sign_response(sp: Spend, msg: dict) -> dict:
    """The ordinary signature of the lock's last check, over sp's outputs. Only after the user confirmed sp again."""
    if msg.get("type") != "sign-request": raise PQSBError("not a sign request")
    version = _int(msg, "version", 1, 2)
    locktime = _int(msg, "locktime", 0, 0xffffffff)
    sequence = _int(msg, "sequence", 0, 0xffffffff)
    z = S.bip143_digest(version, sp.txid, sp.vout, sequence, [(v, spk) for v, _, spk in sp.outputs], locktime,
                        S.last_script_code(sp.lock.script), sp.amount)
    sig = ec.PrivateKey(sp.lock.key.to_bytes(32, "big")).sign(z)
    return dict(type="signature", outpoint=f"{sp.txid}:{sp.vout}", sig=(sig.serialize() + b"\x01").hex())

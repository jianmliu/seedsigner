"""The device side of SegWit PQSB: derivation, the request messages, their checks, and the signature.

Derivation (experimental, not a registered BIP 85 application):
    root32 = BIP 32 private key at m/83696968'/9000'/<net>'/<level code>'/<lock index>'
             net 0 for mainnet, 1 for the test networks; level code = level, + 1000 for regtest test limits
    a stream HMAC-SHA512(root32, "pqsb-segwit/v1" || counter) draws, in order, the cell order, the N scalars and the
    ordinary key, by the rules of qsb2's p2wsh.Lock.generate: one cell of the range L < s <= (q - 1) / 2 per scalar,
    neighbours more than 2L apart, over 2^200 values each.

Messages are JSON objects with "pqsb": 1 and a "type", carried as UR bytes QR codes; the secrets response alone is
binary (see _encode_secrets), half the size of its JSON:
    lock-request   {network, level, index, test}                                -> lock
    spend-request  {network, level, index, test, outpoint, amount, outputs}     -> secrets, after the user confirms
    sign-request   spend-request + {version, locktime, sequence}                -> signature, after the user confirms
outputs: [[sats, address], ...]. amount: the sats of the lock's coin; a wrong amount only makes the signature invalid,
since BIP 143 signs it.
"""
import hashlib
import hmac
import json
import re
from dataclasses import dataclass, field
from typing import List, Tuple

from embit import bip32, ec
from embit.networks import NETWORKS
from embit.script import Script, address_to_scriptpubkey

from . import script as S

PURPOSE, APP = 83696968, 9000
HARD = 0x80000000
NETWORK_INDEX = {"main": 0, "test": 1, "signet": 1, "regtest": 1}
LABEL = b"pqsb-segwit/v1"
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
    def path(self) -> str:
        return f"m/{PURPOSE}h/{APP}h/{NETWORK_INDEX[self.network]}h/{self.level + (1000 if self.test else 0)}h/{self.index}h"


def derive(seed_bytes: bytes, p: Params) -> Tuple[List[int], int]:
    """(the N scalars, the ordinary key) of a lock."""
    root = bip32.HDKey.from_seed(seed_bytes).derive(p.path)
    st = Stream(root.key.secret, LABEL)
    lengths, n, _ = S.layout(p.level, p.test)
    L = S.window(max(lengths))
    lo, hi = L + 1, (S.N - 1) // 2 - L
    width = (hi - lo + 1) // n
    spread = width - 2 * L - 1
    assert spread >= 1 << 200
    cells = list(range(n)); st.shuffle(cells)
    scalars = [lo + c * width + st.below(spread) for c in cells]
    key = 1 + st.below(S.N - 1)
    return scalars, key


@dataclass
class Lock:
    params: Params
    scalars: List[int] = field(repr=False)
    key: int = field(repr=False)

    @classmethod
    def from_seed(cls, seed_bytes: bytes, p: Params) -> "Lock":
        scalars, key = derive(seed_bytes, p)
        return cls(p, scalars, key)

    def __post_init__(self):
        lengths, n, k = S.layout(self.params.level, self.params.test)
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
# The secrets go in binary: they are most of what crosses the QR codes (79 or 88 scalars of 32 bytes), and hex in JSON
# doubles them. Layout, big-endian:
#   "PQSB" | version 1 | type "S" | network (0 main, 1 test, 2 signet, 3 regtest) | level | test (0/1)
#   | lock index (4) | outpoint txid (32, as displayed) | vout (4) | N (1) | N scalars (32 each)
MAGIC, BIN_VERSION, BIN_SECRETS = b"PQSB", 1, b"S"
BIN_NETWORKS = ("main", "test", "signet", "regtest")
_HEAD = 4 + 1 + 1 + 1 + 1 + 1 + 4 + 32 + 4 + 1


def _encode_secrets(msg: dict) -> bytes:
    txid, vout = msg["outpoint"].split(":")
    hexes = msg["scalars"]
    n = len(hexes) // 64
    return (MAGIC + bytes([BIN_VERSION]) + BIN_SECRETS + bytes([BIN_NETWORKS.index(msg["network"]), msg["level"],
            1 if msg.get("test") else 0]) + msg["index"].to_bytes(4, "big") + bytes.fromhex(txid)
            + int(vout).to_bytes(4, "big") + bytes([n]) + bytes.fromhex(hexes))


def _decode_secrets(raw: bytes) -> dict:
    if len(raw) < _HEAD or raw[4] != BIN_VERSION or raw[5:6] != BIN_SECRETS or raw[6] >= len(BIN_NETWORKS) or raw[8] > 1:
        raise PQSBError("not a PQSB secrets message of version 1")
    n = raw[_HEAD - 1]
    if len(raw) != _HEAD + 32 * n:
        raise PQSBError("a PQSB secrets message of the wrong length")
    msg = dict(pqsb=1, type="secrets", network=BIN_NETWORKS[raw[6]], level=raw[7], test=bool(raw[8]),
               index=int.from_bytes(raw[9:13], "big"),
               outpoint=f"{raw[13:45].hex()}:{int.from_bytes(raw[45:49], 'big')}", scalars=raw[_HEAD:].hex())
    p = _params(msg)                                          # a known network and level, a valid index
    if n != S.layout(p.level, p.test)[1]: raise PQSBError("the secrets do not fit the level")
    return msg


def encode(msg: dict) -> bytes:
    """JSON, except a secrets message, which is binary (see above)."""
    if msg.get("type") == "secrets": return _encode_secrets(msg)
    return json.dumps(dict(msg, pqsb=1), sort_keys=True, separators=(",", ":")).encode()


def decode(raw) -> dict:
    """A message, or PQSBError. Accepts bytes or str; a secrets message comes as bytes."""
    if isinstance(raw, (bytes, bytearray)) and raw[:4] == MAGIC:
        return _decode_secrets(bytes(raw))
    try:
        msg = json.loads(raw.decode() if isinstance(raw, (bytes, bytearray)) else raw)
    except (UnicodeDecodeError, ValueError):
        raise PQSBError("not a PQSB message")
    if not isinstance(msg, dict) or msg.get("pqsb") != 1 or msg.get("type") not in TYPES or msg.get("type") == "secrets":
        raise PQSBError("not a PQSB message of version 1")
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
    """The scalars, for the host's search. Only after the user confirmed sp on the screen."""
    p = sp.lock.params
    return dict(type="secrets", network=p.network, level=p.level, index=p.index, test=p.test,
                outpoint=f"{sp.txid}:{sp.vout}", scalars="".join("%064x" % s for s in sp.lock.scalars))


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

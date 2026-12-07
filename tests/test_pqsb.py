"""Tests of seedsigner.pqsb. The cross-checks against the PQSB repository's own implementation (qsb2) run when that
repository is cloned beside this one (../PQSB/pqai-btc-everything/implementation-app) or at $PQSB_APP, and are skipped
otherwise."""
import os
import sys

import pytest
from embit import ec

from seedsigner.models.seed import Seed
from seedsigner.pqsb import device as D, script as S

QSB2 = os.environ.get("PQSB_APP") or os.path.join(os.path.dirname(__file__), "..", "..", "PQSB", "pqai-btc-everything", "implementation-app")
try:
    sys.path.insert(0, QSB2)
    from qsb2 import p2wsh_pins, tx as qtx, ecc as qecc
    HAVE_QSB2 = True
except ImportError:
    HAVE_QSB2 = False
needs_qsb2 = pytest.mark.skipif(not HAVE_QSB2, reason="qsb2 not found")

SEED = Seed(["abandon"] * 11 + ["about"]).seed_bytes
OTHER = Seed(["zoo"] * 11 + ["wrong"]).seed_bytes
TXID = "ab" * 32


def regtest_addr(seed=SEED, i=0):
    from embit import bip32, script
    from embit.networks import NETWORKS
    k = bip32.HDKey.from_seed(seed).derive(f"m/84h/1h/0h/0/{i}")
    return script.p2wpkh(k.key.get_public_key()).address(NETWORKS["regtest"])


def spend_req(**kw):
    m = dict(type="spend-request", network="regtest", level=64, index=0, test=False, outpoint=f"{TXID}:1",
             amount=100_000, outputs=[[98_000, regtest_addr()]])
    m.update(kw)
    return m


class TestDerivation:
    def test_deterministic_and_separated(self):
        p = D.Params("regtest", 64, 0)
        a, b = D.Lock.from_seed(SEED, p), D.Lock.from_seed(SEED, p)
        assert (a.scalars, a.key) == (b.scalars, b.key)
        for q in (D.Params("regtest", 64, 1), D.Params("regtest", 72, 0), D.Params("main", 64, 0),
                  D.Params("regtest", 64, 0, test=True)):
            other = D.Lock.from_seed(SEED, q)
            assert other.key != a.key and not set(other.scalars) & set(a.scalars)
        assert D.Lock.from_seed(OTHER, p).key != a.key

    def test_scalar_seed_gives_the_scalars_and_not_the_key(self):
        p = D.Params("regtest", 64, 0)
        lock = D.Lock.from_seed(SEED, p)
        scalar_seed, key_seed = D.lock_seeds(SEED, p)
        assert scalar_seed == lock.scalar_seed and scalar_seed != key_seed
        assert D.scalars_from_seed(scalar_seed, 64) == lock.scalars             # what the host computes
        assert D.key_from_seed(key_seed) == lock.key
        assert D.key_from_seed(scalar_seed) != lock.key                         # the branches are not interchangeable
        assert not set(D.scalars_from_seed(key_seed, 64)) & set(lock.scalars)

    def test_param_checks(self):
        with pytest.raises(D.PQSBError): D.Params("main", 64, 0, test=True)
        with pytest.raises(D.PQSBError): D.Params("regtest", 65, 0)
        with pytest.raises(D.PQSBError): D.Params("regtest", 64, -1)
        with pytest.raises(D.PQSBError): D.Params("regtest", 64, 1 << 31)
        with pytest.raises(D.PQSBError): D.Params("bitcoin", 64, 0)

    @pytest.mark.parametrize("level", sorted(S.LEVELS))
    def test_sizes(self, level):
        lock = D.Lock.from_seed(SEED, D.Params("regtest", level, 0))
        _, n, _ = S.layout(level)
        assert S.count_ops(lock.script) == 201
        assert len(lock.script) == (1985 if n == 79 else 2176)
        assert len(S.separators_after(lock.script)) == len(S.layout(level)[0])


@needs_qsb2
class TestAgainstQsb2:
    @pytest.mark.parametrize("level,test", [(64, False), (80, False), (95, False), (64, True)])
    def test_script_and_address(self, level, test):
        """qsb2 builds the same script from the same secrets, and its key-generation rules (check_setup) accept them."""
        lock = D.Lock.from_seed(SEED, D.Params("regtest", level, 3, test))
        lengths, n, k = S.layout(level, test)
        ref = p2wsh_pins.PinLock(lock.scalars, lock.key, lengths, k)          # runs check_setup
        assert ref.script == lock.script
        assert ref.pub == lock.pub
        assert qtx.p2wsh_address("regtest", ref.script) == lock.address
        assert [0] + S.separators_after(lock.script) == ref.codes

    def test_digest(self):
        lock = D.Lock.from_seed(SEED, D.Params("regtest", 64, 0))
        spk = bytes.fromhex("0014" + "11" * 20)
        t = qtx.Tx(2, 500_000_123); t.inputs.append(qtx.Input(TXID, 1, 0x80000007)); t.outputs.append((98_000, spk))
        want = t.bip143_digest(0, lock.script[S.separators_after(lock.script)[-1]:], 100_000)
        got = S.bip143_digest(2, TXID, 1, 0x80000007, [(98_000, spk)], 500_000_123, S.last_script_code(lock.script), 100_000)
        assert int.from_bytes(got, "big") == want

    def test_signature_verifies_as_qsb2_expects(self):
        req = spend_req(type="sign-request", version=2, locktime=500_000_000, sequence=0x80000001)
        sp = D.check_spend(SEED, req)
        sig = bytes.fromhex(D.sign_response(sp, req)["sig"])
        r, s, ht = qecc.parse_der(sig)
        assert ht == 1 and s <= qecc.N // 2
        t = qtx.Tx(2, 500_000_000); t.inputs.append(qtx.Input(TXID, 1, 0x80000001))
        t.outputs.append((98_000, sp.outputs[0][2]))
        z = t.bip143_digest(0, S.last_script_code(sp.lock.script), 100_000)
        assert qecc.verify(qecc.decompress(sp.lock.pub), z, r, s)


class TestMessages:
    def test_roundtrip_and_rejects(self):
        m = D.encode(dict(type="lock-request", network="regtest", level=64, index=0))
        assert D.decode(m)["type"] == "lock-request" and D.is_pqsb(m)
        assert not D.is_pqsb(b"policy: 2 of 3")
        assert D.decode(m)["pqsb"] == 2
        assert not D.is_pqsb(b'{"pqsb": 1, "type": "lock"}')                   # version 1, before the scalar seed
        assert not D.is_pqsb(b'{"pqsb": 3, "type": "lock"}')
        assert not D.is_pqsb(b'{"type": "lock-request"}')
        assert not D.is_pqsb(b"\xff\xfe")

    def test_lock_response(self):
        r = D.lock_response(SEED, dict(type="lock-request", network="regtest", level=64, index=5))
        lock = D.Lock.from_seed(SEED, D.Params("regtest", 64, 5))
        assert r["address"] == lock.address and r["address"].startswith("bcrt1q") and r["pub"] == lock.pub.hex()
        assert len(r["fingerprint"]) == 8

    def test_spend_checks(self):
        sp = D.check_spend(SEED, spend_req())
        assert sp.fee == 2_000 and sp.outputs[0][1] == regtest_addr()
        bad = [
            dict(outpoint="xyz:1"), dict(outpoint=f"{TXID}"), dict(amount=0), dict(amount=True),
            dict(outputs=[]), dict(outputs=[[98_000, regtest_addr()]] * 9), dict(outputs=[[100, regtest_addr()]]),
            dict(outputs=[[100_001, regtest_addr()]]),                                 # pays more than the coin
            dict(outputs=[[98_000, "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"]]),    # a mainnet address on regtest
            dict(outputs=[[98_000, "not an address"]]), dict(outputs=[["98000", regtest_addr()]]),
            dict(network="main", test=True), dict(level=63), dict(type="lock-request"),
        ]
        for kw in bad:
            with pytest.raises(D.PQSBError):
                D.check_spend(SEED, spend_req(**kw))

    def test_secrets(self):
        sp = D.check_spend(SEED, spend_req())
        r = D.secrets_response(sp)
        assert set(r) == {"type", "network", "level", "index", "test", "outpoint", "scalar_seed"}
        assert D.scalars_from_seed(bytes.fromhex(r["scalar_seed"]), 64) == sp.lock.scalars
        assert r["outpoint"] == f"{TXID}:1"

    @pytest.mark.parametrize("level,test", [(64, False), (95, False), (64, True)])
    def test_secrets_text(self, level, test):
        sp = D.check_spend(SEED, spend_req(level=level, test=test, index=123456, outpoint=f"{'cd' * 32}:65535"))
        r = D.secrets_response(sp)
        raw = D.encode(r)
        assert raw.startswith(b"PQSB:") and len(raw) == 129                 # whatever the level: one static QR
        assert set(raw[5:]) <= set(b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")       # QR alphanumeric mode
        assert D.decode(raw) == dict(r, pqsb=2) == D.decode(raw.decode()) and D.is_pqsb(raw)

    def test_secrets_text_rejects(self):
        import base64
        good = D.encode(D.secrets_response(D.check_spend(SEED, spend_req())))
        raw = base64.b32decode(good[5:] + b"=" * (-len(good[5:]) % 8))        # 77 bytes
        enc = lambda b: b"PQSB:" + base64.b32encode(b).rstrip(b"=")
        assert D.decode(enc(raw))["type"] == "secrets"
        bad = {
            "one byte short": enc(raw[:-1]),
            "one byte over": enc(raw + b"\x00"),
            "version 1": enc(b"\x01" + raw[1:]),
            "another type": enc(raw[:1] + b"X" + raw[2:]),
            "unknown network": enc(raw[:2] + b"\x09" + raw[3:]),
            "unknown level 65": enc(raw[:3] + b"\x41" + raw[4:]),
            "test flag 2": enc(raw[:4] + b"\x02" + raw[5:]),
            "not base32": b"PQSB:0189!!",
            "prefix only": b"PQSB:",
        }
        for why, b in bad.items():
            with pytest.raises(D.PQSBError):
                D.decode(b)
        with pytest.raises(D.PQSBError):                                   # secrets in JSON are not accepted
            D.decode(D.json.dumps(dict(D.secrets_response(D.check_spend(SEED, spend_req())), pqsb=2)).encode())

    def test_secrets_qr_reads_back(self):
        """The static QR the device shows, rendered and read by zbar, then by SeedSigner's own decoder."""
        from pyzbar import pyzbar
        from seedsigner.models.decode_qr import DecodeQR
        from seedsigner.models.encode_qr import GenericStaticQrEncoder
        r = D.secrets_response(D.check_spend(SEED, spend_req()))
        enc = GenericStaticQrEncoder(data=D.encode(r).decode())
        assert enc.seq_len() == 1
        data = pyzbar.decode(enc.part_to_image(enc.next_part(), 240, 240))[0].data
        dec = DecodeQR()
        dec.add_data(data)
        assert dec.is_complete and dec.is_pqsb and dec.get_pqsb_message() == dict(r, pqsb=2)

    def test_signature_binds_outputs(self):
        req = spend_req(type="sign-request", version=2, locktime=500_000_000, sequence=0x80000001)
        sp = D.check_spend(SEED, req)
        sig = bytes.fromhex(D.sign_response(sp, req)["sig"])
        pub = ec.PublicKey.parse(sp.lock.pub)
        z = lambda outs: S.bip143_digest(2, TXID, 1, 0x80000001, outs, 500_000_000, S.last_script_code(sp.lock.script), 100_000)
        good = [(98_000, sp.outputs[0][2])]
        assert pub.verify(ec.Signature.parse(sig[:-1]), z(good))
        assert not pub.verify(ec.Signature.parse(sig[:-1]), z([(98_000, bytes.fromhex("0014" + "22" * 20))]))
        with pytest.raises(D.PQSBError):
            D.sign_response(sp, dict(req, locktime=-1))

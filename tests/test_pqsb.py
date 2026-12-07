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
        a, b = D.derive(SEED, p), D.derive(SEED, p)
        assert a == b
        for q in (D.Params("regtest", 64, 1), D.Params("regtest", 72, 0), D.Params("main", 64, 0),
                  D.Params("regtest", 64, 0, test=True)):
            other = D.derive(SEED, q)
            assert other[1] != a[1] and not set(other[0]) & set(a[0])
        assert D.derive(OTHER, p)[1] != a[1]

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
        assert not D.is_pqsb(b'{"pqsb": 2, "type": "lock"}')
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
        scalars = [int(r["scalars"][i:i + 64], 16) for i in range(0, len(r["scalars"]), 64)]
        assert scalars == sp.lock.scalars and len(scalars) == 79 and r["outpoint"] == f"{TXID}:1"

    @pytest.mark.parametrize("level,test", [(64, False), (95, False), (64, True)])
    def test_secrets_binary(self, level, test):
        sp = D.check_spend(SEED, spend_req(level=level, test=test, index=123456, outpoint=f"{'cd' * 32}:65535"))
        r = D.secrets_response(sp)
        raw = D.encode(r)
        n = S.layout(level, test)[1]
        assert raw[:4] == b"PQSB" and len(raw) == 50 + 32 * n            # 2,578 bytes for 79 scalars, 2,866 for 88
        as_json = D.json.dumps(dict(r, pqsb=1), sort_keys=True, separators=(",", ":")).encode()
        assert len(raw) < 0.52 * len(as_json)                             # about half the JSON form
        assert D.decode(raw) == dict(r, pqsb=1) and D.is_pqsb(raw)

    def test_secrets_binary_rejects(self):
        raw = D.encode(D.secrets_response(D.check_spend(SEED, spend_req())))
        n_at = 49                                                         # the byte holding N
        bad = {
            "one byte short": raw[:-1],
            "one byte over": raw + b"\x00",
            "version 2": raw[:4] + b"\x02" + raw[5:],
            "another type": raw[:5] + b"X" + raw[6:],
            "unknown network": raw[:6] + b"\x09" + raw[7:],
            "unknown level 65": raw[:7] + b"\x41" + raw[8:],
            "N says 80": raw[:n_at] + b"\x50" + raw[n_at + 1:],
            "header only": raw[:n_at + 1],
            "magic only": b"PQSB",
        }
        for why, b in bad.items():
            with pytest.raises(D.PQSBError):
                D.decode(b)
        # Test limits keep level 64's 79 scalars, so setting that byte gives a valid test-limits message.
        assert D.decode(raw[:8] + b"\x01" + raw[9:])["test"] is True
        with pytest.raises(D.PQSBError):                                   # secrets in JSON are not accepted
            D.decode(D.json.dumps(dict(D.secrets_response(D.check_spend(SEED, spend_req())), pqsb=1)).encode())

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

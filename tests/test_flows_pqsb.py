"""Flows of the PQSB views: a host request scanned from the main menu, through to the QR the device shows."""
from base import FlowTest, FlowStep
from embit import ec

from seedsigner.models.encode_qr import UrBytesQrEncoder
from seedsigner.models.seed import Seed
from seedsigner.models.settings import SettingsConstants
from seedsigner.pqsb import device as D, script as S
from seedsigner.views import pqsb_views, scan_views
from seedsigner.views.view import ErrorView, MainMenuView

from test_pqsb import SEED, TXID, regtest_addr

MNEMONIC = ["abandon"] * 11 + ["about"]


def qr_parts(msg: dict):
    """The QR parts for msg: a host's request as UR bytes (enough of the fountain to decode), a device's response as
    its one static text QR."""
    if msg["type"] in D.TEXT_TYPES:
        return [D.encode(msg).decode()]
    enc = UrBytesQrEncoder(data=D.encode(msg), qr_density=SettingsConstants.DENSITY__HIGH)
    return [enc.next_part() for _ in range(2 * enc.seq_len() + 2)]


def scan(msg: dict):
    def load(view: scan_views.ScanView):
        for part in qr_parts(msg):
            view.decoder.add_data(part)
            if view.decoder.is_complete: break
    return load


class TestPQSBFlows(FlowTest):
    def setup_method(self):
        super().setup_method()
        self.settings.set_value(SettingsConstants.SETTING__NETWORK, SettingsConstants.REGTEST)
        self.controller.storage.set_pending_seed(Seed(MNEMONIC))
        self.controller.storage.finalize_pending_seed()
        self.shown = {}

    def capture(self, view: pqsb_views.PQSBQRDisplayView):
        """Records the response the view shows, and checks it is one static QR and no secret is in the view's args
        (they are logged)."""
        from unittest.mock import patch
        from seedsigner.models.encode_qr import GenericStaticQrEncoder
        assert "scalar" not in repr(view.__dict__)
        with patch.object(view, "run_screen") as run_screen:
            view.run()
        encoder = run_screen.call_args.kwargs["qr_encoder"]
        assert isinstance(encoder, GenericStaticQrEncoder) and encoder.seq_len() == 1
        self.shown = view.payload()

    def lock_req(self, **kw):
        return dict(dict(type="lock-request", network="regtest", level=64, index=7, pqsb=1), **kw)

    def spend_req(self, kind="spend-request", **kw):
        m = dict(type=kind, network="regtest", level=64, index=7, outpoint=f"{TXID}:0", amount=100_000,
                 outputs=[[60_000, regtest_addr()], [38_000, regtest_addr(i=1)]], pqsb=1)
        if kind == "sign-request": m.update(version=2, locktime=500_000_321, sequence=0x80000005)
        return dict(m, **kw)

    def test_lock_flow(self):
        self.run_sequence([
            FlowStep(MainMenuView, button_data_selection=MainMenuView.SCAN),
            FlowStep(scan_views.ScanView, before_run=scan(self.lock_req())),
            FlowStep(pqsb_views.PQSBSelectSeedView, screen_return_value=0),
            FlowStep(pqsb_views.PQSBLockView, button_data_selection=pqsb_views.PQSBLockView.EXPORT),
            FlowStep(pqsb_views.PQSBQRDisplayView, before_run=self.capture),
            FlowStep(MainMenuView),
        ])
        lock = D.Lock.from_seed(SEED, D.Params("regtest", 64, 7))
        assert self.shown["type"] == "lock" and self.shown["address"] == lock.address
        assert self.shown["fingerprint"] == lock.fingerprint

    def test_spend_flow_releases_secrets_after_each_output_and_the_warning(self):
        self.run_sequence([
            FlowStep(MainMenuView, button_data_selection=MainMenuView.SCAN),
            FlowStep(scan_views.ScanView, before_run=scan(self.spend_req())),
            FlowStep(pqsb_views.PQSBSelectSeedView, screen_return_value=0),
            FlowStep(pqsb_views.PQSBOutputView, button_data_selection=pqsb_views.PQSBOutputView.NEXT),
            FlowStep(pqsb_views.PQSBOutputView, button_data_selection=pqsb_views.PQSBOutputView.NEXT),
            FlowStep(pqsb_views.PQSBFeeView, button_data_selection=pqsb_views.PQSBFeeView.RELEASE),
            FlowStep(pqsb_views.PQSBReleaseWarningView, button_data_selection=pqsb_views.PQSBReleaseWarningView.RELEASE),
            FlowStep(pqsb_views.PQSBQRDisplayView, before_run=self.capture),
            FlowStep(MainMenuView),
        ])
        lock = D.Lock.from_seed(SEED, D.Params("regtest", 64, 7))
        got = D.scalars_from_seed(bytes.fromhex(self.shown["scalar_seed"]), 64)
        assert self.shown["type"] == "secrets" and got == lock.scalars

    def test_sign_flow_signs_the_shown_outputs(self):
        req = self.spend_req("sign-request")
        self.run_sequence([
            FlowStep(MainMenuView, button_data_selection=MainMenuView.SCAN),
            FlowStep(scan_views.ScanView, before_run=scan(req)),
            FlowStep(pqsb_views.PQSBSelectSeedView, screen_return_value=0),
            FlowStep(pqsb_views.PQSBOutputView, button_data_selection=pqsb_views.PQSBOutputView.NEXT),
            FlowStep(pqsb_views.PQSBOutputView, button_data_selection=pqsb_views.PQSBOutputView.NEXT),
            FlowStep(pqsb_views.PQSBFeeView, button_data_selection=pqsb_views.PQSBFeeView.SIGN),
            FlowStep(pqsb_views.PQSBQRDisplayView, before_run=self.capture),
            FlowStep(MainMenuView),
        ])
        sp = D.check_spend(SEED, req)
        z = S.bip143_digest(2, TXID, 0, 0x80000005, [(v, spk) for v, _, spk in sp.outputs], 500_000_321,
                            S.last_script_code(sp.lock.script), 100_000)
        sig = bytes.fromhex(self.shown["sig"])
        assert sig[-1] == 1 and ec.PublicKey.parse(sp.lock.pub).verify(ec.Signature.parse(sig[:-1]), z)

    def test_back_from_the_warning_releases_nothing(self):
        from seedsigner.gui.screens.screen import RET_CODE__BACK_BUTTON
        self.run_sequence([
            FlowStep(MainMenuView, button_data_selection=MainMenuView.SCAN),
            FlowStep(scan_views.ScanView, before_run=scan(self.spend_req())),
            FlowStep(pqsb_views.PQSBSelectSeedView, screen_return_value=0),
            FlowStep(pqsb_views.PQSBOutputView, button_data_selection=pqsb_views.PQSBOutputView.NEXT),
            FlowStep(pqsb_views.PQSBOutputView, button_data_selection=pqsb_views.PQSBOutputView.NEXT),
            FlowStep(pqsb_views.PQSBFeeView, button_data_selection=pqsb_views.PQSBFeeView.RELEASE),
            FlowStep(pqsb_views.PQSBReleaseWarningView, screen_return_value=RET_CODE__BACK_BUTTON),
            FlowStep(pqsb_views.PQSBFeeView),
        ])
        assert self.shown == {}

    def _refused(self, msg, at=pqsb_views.PQSBSelectSeedView, before=()):
        self.run_sequence([
            FlowStep(MainMenuView, button_data_selection=MainMenuView.SCAN),
            FlowStep(scan_views.ScanView, before_run=scan(msg)),
            *before,
            FlowStep(at, is_redirect=True),
            FlowStep(ErrorView),
        ])

    def test_network_mismatch(self):
        self._refused(self.lock_req(network="main"))

    def test_not_a_request(self):
        self._refused(D.lock_response(SEED, self.lock_req()))                                   # a response
        sp = D.check_spend(SEED, self.spend_req())
        self.setup_method()
        self._refused(D.secrets_response(sp))                                                   # another response

    def test_no_seed_loaded(self):
        self.controller.storage.seeds.clear()
        self._refused(self.lock_req())

    def test_bad_output_refused_before_anything_is_shown(self):
        bad = self.spend_req(outputs=[[98_000, "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"]])   # a mainnet address
        self._refused(bad, at=pqsb_views.PQSBOutputView,
                      before=[FlowStep(pqsb_views.PQSBSelectSeedView, screen_return_value=0)])

    def test_outputs_over_the_coin_refused(self):
        self._refused(self.spend_req(amount=50_000), at=pqsb_views.PQSBOutputView,
                      before=[FlowStep(pqsb_views.PQSBSelectSeedView, screen_return_value=0)])

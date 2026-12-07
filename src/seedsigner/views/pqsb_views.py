"""PQSB views (experimental): a host's request is scanned from the main Scan menu and routed here.

    lock-request   select seed -> lock summary -> lock QR
    spend-request  select seed -> each output -> coin and fee -> release warning -> secrets QR
    sign-request   select seed -> each output -> coin and fee -> sign -> signature QR

The device keeps nothing between requests: every view rebuilds the lock from the seed and the request (see
seedsigner/pqsb/device.py), and the signature is made only for the outputs shown and approved in this flow.
"""
import logging
from gettext import gettext as _

from seedsigner.gui.components import SeedSignerIconConstants
from seedsigner.gui.screens.screen import (RET_CODE__BACK_BUTTON, ButtonListScreen, ButtonOption, DireWarningScreen,
                                           LargeIconStatusScreen, QRDisplayScreen, WarningScreen)
from seedsigner.models.settings import SettingsConstants
from seedsigner.pqsb import device as D
from seedsigner.views.view import BackStackView, Destination, ErrorView, MainMenuView, View

logger = logging.getLogger(__name__)

# The requests a network setting accepts: SeedSigner's testnet setting stands for testnet and signet alike.
SETTING_NETWORKS = {SettingsConstants.MAINNET: ("main",), SettingsConstants.TESTNET: ("test", "signet"),
                    SettingsConstants.REGTEST: ("regtest",)}
HIGH_FEE_PERCENT = 10


def _error(headline: str, text: str) -> Destination:
    return Destination(ErrorView, view_args=dict(status_headline=headline, text=text, button_text=_("Back"),
                                                 next_destination=Destination(MainMenuView, clear_history=True)))


class _PQSBView(View):
    def __init__(self, msg: dict, seed_num: int = None):
        super().__init__()
        self.msg, self.seed_num = msg, seed_num

    @property
    def seed_bytes(self) -> bytes:
        return self.controller.storage.seeds[self.seed_num].seed_bytes

    def spend(self) -> D.Spend:
        return D.check_spend(self.seed_bytes, self.msg)


class PQSBSelectSeedView(_PQSBView):
    def run(self):
        kind = self.msg.get("type")
        if kind not in ("lock-request", "spend-request", "sign-request"):
            return _error(_("Not a request"), _("This PQSB message is not a request for this device."))
        setting = self.settings.get_value(SettingsConstants.SETTING__NETWORK)
        if self.msg.get("network") not in SETTING_NETWORKS[setting]:
            return _error(_("Network Mismatch"), _("The request is for {}. Change the network setting first.").format(
                self.msg.get("network")))
        seeds = self.controller.storage.seeds
        if not seeds:
            return _error(_("No seed loaded"), _("Load the seed of this lock first, then scan the request again."))

        button_data = [ButtonOption(s.get_fingerprint(setting), SeedSignerIconConstants.FINGERPRINT) for s in seeds]
        selected = self.run_screen(ButtonListScreen, title=_("PQSB: Select Seed"), is_button_text_centered=False,
                                   button_data=button_data)
        if selected == RET_CODE__BACK_BUTTON:
            return Destination(BackStackView)
        nxt = PQSBLockView if kind == "lock-request" else PQSBOutputView
        return Destination(nxt, view_args=dict(msg=self.msg, seed_num=selected))


class PQSBLockView(_PQSBView):
    EXPORT = ButtonOption("Export lock")

    def run(self):
        try:
            resp = D.lock_response(self.seed_bytes, self.msg)
        except D.PQSBError as e:
            return _error(_("Invalid request"), str(e))
        selected = self.run_screen(
            LargeIconStatusScreen,
            title=_("PQSB Lock"),
            status_icon_name=SeedSignerIconConstants.FINGERPRINT,
            status_headline=_("Level {} · lock #{}").format(resp["level"], resp["index"]) + (" (test)" if resp["test"] else ""),
            # The full address goes to the host in the lock QR; the screen shows the fingerprint, SHA256 of the
            # script, which the host shows too, and the address's ends.
            text=_("Fingerprint {}").format(resp["fingerprint"]) + "\n" + resp["address"][:12] + "…" + resp["address"][-8:],
            button_data=[self.EXPORT],
        )
        if selected == RET_CODE__BACK_BUTTON:
            return Destination(BackStackView)
        return Destination(PQSBQRDisplayView, view_args=dict(msg=self.msg, seed_num=self.seed_num, what="lock"))


class PQSBOutputView(_PQSBView):
    NEXT = ButtonOption("Next")

    def __init__(self, msg: dict, seed_num: int, output_num: int = 0):
        super().__init__(msg, seed_num)
        self.output_num = output_num

    def run(self):
        from seedsigner.gui.screens.psbt_screens import PSBTAddressDetailsScreen
        try:
            sp = self.spend()
        except D.PQSBError as e:
            return _error(_("Invalid request"), str(e))
        sats, address, _spk = sp.outputs[self.output_num]
        title = _("Will Send")
        if len(sp.outputs) > 1:
            title += f" (#{self.output_num + 1})"
        selected = self.run_screen(PSBTAddressDetailsScreen, title=title, button_data=[self.NEXT], address=address,
                                   amount=sats)
        if selected == RET_CODE__BACK_BUTTON:
            return Destination(BackStackView)
        if self.output_num + 1 < len(sp.outputs):
            return Destination(PQSBOutputView, view_args=dict(msg=self.msg, seed_num=self.seed_num,
                                                              output_num=self.output_num + 1))
        return Destination(PQSBFeeView, view_args=dict(msg=self.msg, seed_num=self.seed_num))


class PQSBFeeView(_PQSBView):
    RELEASE = ButtonOption("Release secrets")
    SIGN = ButtonOption("Sign", SeedSignerIconConstants.SIGN)

    def run(self):
        try:
            sp = self.spend()
        except D.PQSBError as e:
            return _error(_("Invalid request"), str(e))
        p = sp.lock.params
        signing = self.msg["type"] == "sign-request"
        button = self.SIGN if signing else self.RELEASE
        high = sp.fee * 100 > sp.amount * HIGH_FEE_PERCENT
        text = (_("Lock {} · L{} #{}").format(sp.lock.fingerprint, p.level, p.index) + "\n"
                + _("Coin {:,} sats").format(sp.amount) + "\n" + _("Fee {:,} sats").format(sp.fee))
        selected = self.run_screen(
            WarningScreen if high else LargeIconStatusScreen,
            title=_("PQSB Spend"),
            status_icon_name=SeedSignerIconConstants.WARNING if high else SeedSignerIconConstants.SIGN,
            status_headline=_("High fee") if high else (_("Sign this spend?") if signing else _("Spend this lock?")),
            text=text,
            button_data=[button],
        )
        if selected == RET_CODE__BACK_BUTTON:
            return Destination(BackStackView)
        if signing:
            try:
                D.sign_response(sp, self.msg)                   # refuse a bad request here, before the QR view
            except D.PQSBError as e:
                return _error(_("Invalid request"), str(e))
            return Destination(PQSBQRDisplayView, view_args=dict(msg=self.msg, seed_num=self.seed_num, what="signature"))
        return Destination(PQSBReleaseWarningView, view_args=dict(msg=self.msg, seed_num=self.seed_num))


class PQSBReleaseWarningView(_PQSBView):
    RELEASE = ButtonOption("Release")

    def run(self):
        try:
            sp = self.spend()
        except D.PQSBError as e:
            return _error(_("Invalid request"), str(e))
        selected = self.run_screen(
            DireWarningScreen,
            title=_("PQSB Secrets"),
            status_headline=_("Secrets will leave"),
            text=_("The host needs them to search. They go public once this spend confirms."),
            button_data=[self.RELEASE],
        )
        if selected == RET_CODE__BACK_BUTTON:
            return Destination(BackStackView)
        return Destination(PQSBQRDisplayView, view_args=dict(msg=self.msg, seed_num=self.seed_num, what="secrets"))


class PQSBQRDisplayView(_PQSBView):
    """Shows the response as a QR. It is computed here from the request and the seed, never passed in: view args are
    logged and kept in the back stack, and the secrets must be in neither."""

    def __init__(self, msg: dict, seed_num: int, what: str):
        super().__init__(msg, seed_num)
        self.what = what

    def payload(self) -> dict:
        if self.what == "lock":
            return D.lock_response(self.seed_bytes, self.msg)
        if self.what == "secrets":
            return D.secrets_response(self.spend())
        if self.what == "signature":
            return D.sign_response(self.spend(), self.msg)
        raise D.PQSBError(f"unknown response {self.what!r}")

    def run(self):
        from seedsigner.models.encode_qr import GenericStaticQrEncoder, UrBytesQrEncoder
        data = D.encode(self.payload())
        if self.what == "secrets":                          # 129 characters of text: one static QR
            qr_encoder = GenericStaticQrEncoder(data=data.decode())
        else:
            qr_encoder = UrBytesQrEncoder(data=data,
                                          qr_density=self.settings.get_value(SettingsConstants.SETTING__QR_DENSITY))
        self.run_screen(QRDisplayScreen, qr_encoder=qr_encoder)
        # Done: back to the main menu, dropping this flow from the history.
        return Destination(MainMenuView, clear_history=True)

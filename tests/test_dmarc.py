import pytest

from recon import dns_intel
from recon.dns_intel import dmarc_parent_domains, evaluate_dmarc_policy, select_dmarc_record

NONE = ["v=DMARC1; p=none"]
REJECT = ["v=DMARC1; p=reject"]


def _posture(monkeypatch: pytest.MonkeyPatch, host: str, answers: dict) -> tuple[dict, dict]:
    monkeypatch.setattr(
        dns_intel, "_query_records", lambda name, kind: answers.get(name, []) if kind == "TXT" else []
    )
    result = dns_intel.resolve_dns_intel(host, "93.184.216.34", False)
    return result["posture"], result["records"]


def test_parent_domains_are_nearest_first_without_the_top_level_domain() -> None:
    assert dmarc_parent_domains("a.shop.example.com") == ["shop.example.com", "example.com"]
    assert dmarc_parent_domains("example.com") == []


def test_long_names_never_need_more_than_eight_lookups() -> None:
    parents = dmarc_parent_domains("a.b.c.d.e.f.g.h.i.example.com")
    assert parents[0] == "e.f.g.h.i.example.com"
    assert len(parents) + 1 <= 8


def test_subdomain_inherits_parent_policy(monkeypatch: pytest.MonkeyPatch) -> None:
    posture, records = _posture(monkeypatch, "shop.example.com", {"_dmarc.example.com": REJECT})
    assert posture["dmarc_configured"] is True
    assert posture["dmarc_policy"] == "reject"
    assert posture["dmarc_domain"] == "example.com"
    assert records["DMARC"] == REJECT


def test_subdomain_policy_tag_applies_only_when_inherited() -> None:
    record = ["v=DMARC1; p=reject; sp=none"]
    assert evaluate_dmarc_policy(record)[:2] == (True, "reject")
    assert evaluate_dmarc_policy(record, inherited=True)[:2] == (False, "none")


def test_own_record_wins_over_parent(monkeypatch: pytest.MonkeyPatch) -> None:
    posture, _ = _posture(
        monkeypatch,
        "shop.example.com",
        {"_dmarc.shop.example.com": NONE, "_dmarc.example.com": REJECT},
    )
    assert posture["dmarc_policy"] == "none"
    assert posture["dmarc_domain"] == "shop.example.com"


def test_missing_everywhere_is_still_reported_as_missing(monkeypatch: pytest.MonkeyPatch) -> None:
    posture, _ = _posture(monkeypatch, "shop.example.com", {})
    assert posture["dmarc_policy"] == "missing"
    assert posture["dmarc_domain"] == ""


@pytest.mark.parametrize("failed_name", ["_dmarc.shop.example.com", "_dmarc.example.com"])
def test_failed_lookup_is_unavailable_not_missing(
    monkeypatch: pytest.MonkeyPatch, failed_name: str
) -> None:
    posture, _ = _posture(monkeypatch, "shop.example.com", {failed_name: None})
    assert posture["dmarc_policy"] == "unavailable"


def test_failed_host_lookup_does_not_assume_the_parent_policy(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    posture, _ = _posture(
        monkeypatch, "shop.example.com", {"_dmarc.shop.example.com": None, "_dmarc.example.com": REJECT}
    )
    assert posture["dmarc_policy"] == "unavailable"


def test_public_suffix_markers_set_the_organizational_domain() -> None:
    psd = ["v=DMARC1; p=reject; psd=y"]
    own = ["v=DMARC1; p=quarantine; psd=n"]
    parents = [("a.org.test", NONE), ("org.test", own), ("test.example", REJECT)]
    assert select_dmarc_record("x.a.org.test", [], parents) == ("org.test", own)
    parents = [("shop.bank.test", NONE), ("bank.test", psd)]
    assert select_dmarc_record("a.shop.bank.test", [], parents) == ("shop.bank.test", NONE)
    assert select_dmarc_record("shop.bank.test", [], [("bank.test", psd)]) == ("bank.test", psd)
    # Without markers, the highest record is the organizational domain.
    assert select_dmarc_record("x.a.b.test", [], [("a.b.test", NONE), ("b.test", REJECT)]) == (
        "b.test",
        REJECT,
    )


def test_long_txt_answers_do_not_hide_the_spf_record(monkeypatch: pytest.MonkeyPatch) -> None:
    class _Record:
        def __init__(self, text: str) -> None:
            self.strings = [text.encode()]

    class _Resolver:
        def resolve(self, *_args):
            return [_Record(f"verification={n}") for n in range(20)] + [_Record("v=spf1 ~all")]

    monkeypatch.setattr(dns_intel, "_make_resolver", lambda: _Resolver())
    records = dns_intel._query_records("example.com", "TXT")
    assert records is not None
    assert len(records) == 12
    assert dns_intel.evaluate_spf_policy(records)[0] is True

from helpers import dkim_record, rsa_public_key_b64

from coldready.dkim import find_keys, parse_key
from coldready.dmarc import check_dmarc, parse_tags, suggest_dmarc
from coldready.resolver import FakeResolver


def test_key_bits_spki_and_pkcs1():
    import base64

    from coldready.dkim import rsa_key_bits

    assert rsa_key_bits(base64.b64decode(rsa_public_key_b64(2048))) == 2048
    assert rsa_key_bits(base64.b64decode(rsa_public_key_b64(1024))) == 1024
    assert rsa_key_bits(base64.b64decode(rsa_public_key_b64(2048, spki=False))) == 2048
    assert rsa_key_bits(b"\x01\x02") is None


def test_parse_key_handles_spaces_and_revoked():
    key = rsa_public_key_b64(2048)
    spaced = f"v=DKIM1; k=rsa; p={key[:40]} {key[40:]}"
    assert parse_key("google", spaced).bits == 2048
    assert parse_key("google", "v=DKIM1; p=").revoked
    assert parse_key("google", "v=DKIM1; p=!!!").error


def test_find_keys_uses_selectors_in_order():
    r = FakeResolver({
        ("TXT", "selector1._domainkey.d.com"): [dkim_record(2048)],
        ("TXT", "custom._domainkey.d.com"): ["v=spf1 nope"],
    })
    keys, errors = find_keys("d.com", r, ["custom", "selector1", "selector1"])
    assert [k.selector for k in keys] == ["selector1"]
    assert errors == []
    assert r.queries.count(("TXT", "selector1._domainkey.d.com")) == 1


def test_dmarc_parse_and_validate():
    r = FakeResolver({("TXT", "_dmarc.d.com"): ["v=DMARC1; p=quarantine; rua=mailto:a@d.com; pct=50"]})
    res = check_dmarc("d.com", r)
    assert res.policy == "quarantine"
    assert res.rua == ["mailto:a@d.com"]
    assert res.pct == 50
    assert res.errors == []


def test_dmarc_errors():
    r = FakeResolver({("TXT", "_dmarc.d.com"): ["v=DMARC1; p=block; rua=a@d.com; pct=200"]})
    res = check_dmarc("d.com", r)
    assert len(res.errors) == 3


def test_dmarc_missing_policy():
    res = check_dmarc("d.com", FakeResolver({("TXT", "_dmarc.d.com"): ["v=DMARC1; rua=mailto:a@d.com"]}))
    assert any("no p= tag" in e for e in res.errors)


def test_dmarc_helpers():
    assert parse_tags("v=DMARC1;p=none ; rua = mailto:x@y.com")["rua"] == "mailto:x@y.com"
    assert suggest_dmarc("d.com") == "v=DMARC1; p=none; rua=mailto:dmarc@d.com"
    assert suggest_dmarc("d.com", "r@main.com").endswith("mailto:r@main.com")

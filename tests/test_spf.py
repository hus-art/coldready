from coldready.resolver import FakeResolver
from coldready.spf import check_spf, is_spf, merge_spf, parse_terms, suggest_spf


def test_is_spf():
    assert is_spf("v=spf1 -all")
    assert is_spf("V=SPF1 include:_spf.google.com ~all")
    assert not is_spf("v=spf10 -all")
    assert not is_spf("google-site-verification=abc")


def test_parse_terms():
    terms = parse_terms("v=spf1 ip4:1.2.3.0/24 -include:x.com a/24 ~all redirect=_spf.y.com")
    assert [(t.kind, t.name, t.qualifier) for t in terms] == [
        ("mechanism", "ip4", "+"),
        ("mechanism", "include", "-"),
        ("mechanism", "a", "+"),
        ("mechanism", "all", "~"),
        ("modifier", "redirect", "+"),
    ]
    assert terms[0].value == "1.2.3.0/24"
    assert terms[1].value == "x.com"
    assert terms[4].value == "_spf.y.com"


def test_counts_nested_lookups():
    r = FakeResolver({
        ("TXT", "d.com"): ["v=spf1 include:a.com mx ~all"],
        ("TXT", "a.com"): ["v=spf1 include:b.com a ip4:1.1.1.1 -all"],
        ("TXT", "b.com"): ["v=spf1 ip4:2.2.2.2 -all"],
    })
    res = check_spf("d.com", r)
    assert res.lookups == 4  # include:a, mx, include:b, a
    assert res.all_qualifier == "~"
    assert res.includes == ["a.com", "b.com"]
    assert res.errors == []


def test_too_many_lookups():
    includes = " ".join(f"include:s{i}.com" for i in range(11))
    records = {("TXT", "d.com"): [f"v=spf1 {includes} ~all"]}
    records.update({("TXT", f"s{i}.com"): ["v=spf1 ip4:1.1.1.1 -all"] for i in range(11)})
    res = check_spf("d.com", FakeResolver(records))
    assert res.lookups == 11


def test_include_without_spf_is_error():
    r = FakeResolver({("TXT", "d.com"): ["v=spf1 include:gone.com ~all"]})
    res = check_spf("d.com", r)
    assert any("gone.com has no SPF record" in e for e in res.errors)


def test_include_loop():
    r = FakeResolver({
        ("TXT", "d.com"): ["v=spf1 include:a.com ~all"],
        ("TXT", "a.com"): ["v=spf1 include:d.com ~all"],
    })
    res = check_spf("d.com", r)
    assert any("loop" in e for e in res.errors)


def test_redirect_supplies_all():
    r = FakeResolver({
        ("TXT", "d.com"): ["v=spf1 redirect=_spf.d.com"],
        ("TXT", "_spf.d.com"): ["v=spf1 include:_spf.google.com -all"],
        ("TXT", "_spf.google.com"): ["v=spf1 ip4:1.1.1.1 ~all"],
    })
    res = check_spf("d.com", r)
    assert res.all_qualifier == "-"
    assert "_spf.google.com" in res.includes
    assert res.lookups == 2


def test_multiple_records_not_walked():
    r = FakeResolver({("TXT", "d.com"): ["v=spf1 -all", "v=spf1 include:x.com ~all", "other"]})
    res = check_spf("d.com", r)
    assert res.multiple and res.record is None


def test_unknown_mechanism():
    res = check_spf("d.com", FakeResolver({("TXT", "d.com"): ["v=spf1 inclde:x.com ~all"]}))
    assert any("Unknown SPF mechanism 'inclde'" in e for e in res.errors)


def test_suggest_spf():
    assert suggest_spf(None, "_spf.google.com") == "v=spf1 include:_spf.google.com ~all"
    assert suggest_spf("v=spf1 ip4:1.1.1.1 +all", "_spf.google.com") == \
        "v=spf1 include:_spf.google.com ip4:1.1.1.1 ~all"
    assert suggest_spf("v=spf1 include:_spf.google.com -all", "_spf.google.com") == \
        "v=spf1 include:_spf.google.com -all"
    assert suggest_spf("v=spf1 ip4:1.1.1.1") == "v=spf1 ip4:1.1.1.1 ~all"


def test_merge_spf():
    merged = merge_spf(["v=spf1 include:a.com -all", "v=spf1 include:b.com include:a.com ~all"])
    assert merged == "v=spf1 include:a.com include:b.com ~all"
    assert merge_spf(["v=spf1 include:a.com -all"], "_spf.google.com").startswith("v=spf1 include:_spf.google.com")

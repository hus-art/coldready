import json

import pytest
from helpers import dkim_record

from coldready import AuditOptions, audit_domain, audit_domains
from coldready.audit import normalize_domain
from coldready.cli import main, read_domains
from coldready.report import to_csv, to_json, to_markdown, to_text
from coldready.resolver import FakeResolver

GOOGLE_SPF = ("TXT", "_spf.google.com"), ["v=spf1 include:_netblocks.google.com ~all"]
NETBLOCKS = ("TXT", "_netblocks.google.com"), ["v=spf1 ip4:35.190.247.0/24 ~all"]


def google_domain(name="getacme.com", overrides=None):
    records = {
        ("MX", name): [(1, "smtp.google.com.")],
        ("TXT", name): ["v=spf1 include:_spf.google.com ~all"],
        ("TXT", f"google._domainkey.{name}"): [dkim_record(2048)],
        ("TXT", f"_dmarc.{name}"): [f"v=DMARC1; p=none; rua=mailto:dmarc@{name}"],
        GOOGLE_SPF[0]: GOOGLE_SPF[1],
        NETBLOCKS[0]: NETBLOCKS[1],
    }
    for key, value in (overrides or {}).items():
        records[key] = value
    return records


def statuses(report, check):
    return [f.status for f in report.findings if f.check == check]


def test_healthy_google_domain_is_ready():
    report = audit_domain("getacme.com", FakeResolver(google_domain()))
    assert report.provider == "Google Workspace"
    assert report.verdict == "ready", [f.message for f in report.problems]
    assert set(report.to_dict()["summary"]) == {"mx", "spf", "dkim", "dmarc"}


def test_nxdomain_stops_early():
    report = audit_domain("nope-acme.com", FakeResolver({}, nxdomain=["nope-acme.com"]))
    assert report.verdict == "not ready"
    assert len(report.findings) == 1


def test_broken_resolver_is_not_reported_as_unregistered():
    report = audit_domain("gmail.com", FakeResolver({}, nxdomain=["gmail.com", "com"]))
    assert [f.status for f in report.findings] == ["error"]
    assert "resolver" in report.findings[0].message
    assert report.verdict == "could not check"


def test_invalid_domain():
    report = audit_domain("not a domain", FakeResolver({}))
    assert report.verdict == "not ready"


def test_missing_everything_gives_fixes():
    report = audit_domain("bare.com", FakeResolver({}), AuditOptions(provider="google"))
    assert report.verdict == "not ready"
    fixes = {f.check: f.fix for f in report.findings if f.fix}
    assert "v=spf1 include:_spf.google.com ~all" in fixes["spf"]
    assert "_dmarc.bare.com" in fixes["dmarc"]
    assert "google._domainkey" in [f.message for f in report.findings if f.check == "dkim"][0]


def test_google_mx_without_google_spf_fails():
    records = google_domain(overrides={("TXT", "getacme.com"): ["v=spf1 include:sendgrid.net ~all"],
                               ("TXT", "sendgrid.net"): ["v=spf1 ip4:1.1.1.1 -all"]})
    report = audit_domain("getacme.com", FakeResolver(records))
    spf = [f for f in report.findings if f.check == "spf" and f.status == "fail"]
    assert spf and "_spf.google.com" in spf[0].message
    assert spf[0].fix == "Use: v=spf1 include:_spf.google.com include:sendgrid.net ~all"


def test_plus_all_and_short_dkim_key():
    records = google_domain(overrides={
        ("TXT", "getacme.com"): ["v=spf1 include:_spf.google.com +all"],
        ("TXT", "google._domainkey.getacme.com"): [dkim_record(1024)],
    })
    report = audit_domain("getacme.com", FakeResolver(records))
    assert "fail" in statuses(report, "spf")
    assert statuses(report, "dkim") == ["warn"]


def test_multiple_spf_and_dmarc_records():
    records = google_domain(overrides={
        ("TXT", "getacme.com"): ["v=spf1 include:_spf.google.com ~all", "v=spf1 include:x.com -all"],
        ("TXT", "_dmarc.getacme.com"): ["v=DMARC1; p=none", "v=DMARC1; p=reject"],
    })
    report = audit_domain("getacme.com", FakeResolver(records))
    assert statuses(report, "spf") == ["fail"]
    assert statuses(report, "dmarc") == ["fail"]


def test_microsoft_detected_and_dkim_expected():
    records = {
        ("MX", "trybrand.com"): [(0, "trybrand-com.mail.protection.outlook.com")],
        ("TXT", "trybrand.com"): ["v=spf1 include:spf.protection.outlook.com -all"],
        ("TXT", "spf.protection.outlook.com"): ["v=spf1 ip4:40.92.0.0/15 -all"],
        ("TXT", "_dmarc.trybrand.com"): ["v=DMARC1; p=none"],
    }
    report = audit_domain("trybrand.com", FakeResolver(records))
    assert report.provider == "Microsoft 365"
    dkim = [f for f in report.findings if f.check == "dkim"][0]
    assert dkim.status == "warn" and "selector1._domainkey" in dkim.message
    assert "--selector" in dkim.message
    assert statuses(report, "dmarc") == ["warn", "pass"]  # no rua


def test_unknown_provider_dkim_is_warning():
    records = {
        ("MX", "odd.com"): [(10, "mail.odd.com")],
        ("TXT", "odd.com"): ["v=spf1 ip4:1.2.3.4 -all"],
        ("TXT", "_dmarc.odd.com"): ["v=DMARC1; p=reject; rua=mailto:x@odd.com"],
    }
    report = audit_domain("odd.com", FakeResolver(records))
    assert report.provider is None
    assert statuses(report, "dkim") == ["warn"]
    assert report.verdict == "ready with warnings"


def test_given_selector_missing_is_failure():
    report = audit_domain("getacme.com", FakeResolver(google_domain()), AuditOptions(selectors=["nokey"]))
    # the google default key still passes, but the selector the user named is reported missing
    assert statuses(report, "dkim") == ["pass"]
    empty = audit_domain("bare.com", FakeResolver({("MX", "bare.com"): [(1, "smtp.google.com")]}),
                         AuditOptions(selectors=["nokey"]))
    assert statuses(empty, "dkim") == ["fail"]


def test_custom_selector():
    records = google_domain(overrides={("TXT", "google._domainkey.getacme.com"): []})
    records[("TXT", "mykey._domainkey.getacme.com")] = [dkim_record(2048)]
    report = audit_domain("getacme.com", FakeResolver(records), AuditOptions(selectors=["mykey"]))
    assert statuses(report, "dkim") == ["pass"]


def test_dns_timeout_stops_with_could_not_check():
    report = audit_domain("getacme.com", FakeResolver({}, broken=["getacme.com"]))
    assert [(f.check, f.status) for f in report.findings] == [("domain", "error")]
    assert report.verdict == "could not check"


def test_partial_timeout_is_error_not_pass():
    records = google_domain()
    report = audit_domain("getacme.com", FakeResolver(records, broken=["_dmarc.getacme.com"]))
    assert statuses(report, "dmarc") == ["error"]
    assert report.verdict == "could not check"


def test_redirect_checks():
    res = FakeResolver(google_domain())
    ok = audit_domain("getacme.com", res, AuditOptions(
        check_redirect=True, main_site="acme.com", fetch=lambda url, t: "https://www.acme.com/"))
    assert statuses(ok, "redirect") == ["pass"]

    parked = audit_domain("getacme.com", res, AuditOptions(
        check_redirect=True, fetch=lambda url, t: "https://getacme.com/"))
    assert statuses(parked, "redirect") == ["warn"]

    def boom(url, t):
        raise OSError("connection refused")

    down = audit_domain("getacme.com", res, AuditOptions(check_redirect=True, fetch=boom))
    assert statuses(down, "redirect") == ["warn"]


def test_normalize_domain():
    assert normalize_domain("https://www.GetAcme.com/about?x=1") == "getacme.com"
    assert normalize_domain("james@getacme.com") == "getacme.com"
    assert normalize_domain("getacme.com.") == "getacme.com"


def test_audit_domains_dedupes_and_keeps_order():
    records = {**google_domain("a1.com"), **google_domain("b2.com")}
    reports = audit_domains(["b2.com", "A1.com", "https://b2.com"], FakeResolver(records))
    assert [r.domain for r in reports] == ["b2.com", "a1.com"]


def test_reports_render():
    reports = audit_domains(["getacme.com", "bare.com"], FakeResolver(google_domain()))
    text = to_text(reports)
    assert "getacme.com" in text and "not ready" in text and "fix:" in text
    assert json.loads(to_json(reports))[0]["verdict"] == "ready"
    assert "| getacme.com |" in to_markdown(reports)
    assert to_csv(reports).splitlines()[0].startswith("domain,provider,verdict")


def test_cli_exit_codes(capsys):
    res = FakeResolver(google_domain())
    assert main(["getacme.com"], resolver=res) == 0
    assert main(["getacme.com", "bare.com"], resolver=res) == 1
    odd = FakeResolver({
        ("MX", "odd.com"): [(10, "mail.odd.com")],
        ("TXT", "odd.com"): ["v=spf1 ip4:1.2.3.4 -all"],
        ("TXT", "_dmarc.odd.com"): ["v=DMARC1; p=reject; rua=mailto:x@odd.com"],
    })
    assert main(["odd.com"], resolver=odd) == 0
    assert main(["odd.com", "--strict"], resolver=odd) == 1
    assert main(["getacme.com", "-o", "json"], resolver=res) == 0
    out = capsys.readouterr().out
    assert '"verdict": "ready"' in out


def test_cli_requires_domains():
    with pytest.raises(SystemExit):
        main([], resolver=FakeResolver({}))


def test_read_domains_txt_csv(tmp_path):
    txt = tmp_path / "d.txt"
    txt.write_text("# fleet\ngetacme.com\n\ntryacme.com  # second\n")
    assert read_domains(str(txt)) == ["getacme.com", "tryacme.com"]
    csv_file = tmp_path / "d.csv"
    csv_file.write_text("#,Domain,Mailbox Provider\n1,getacme.com,Google\n2,tryacme.com,Microsoft\n")
    assert read_domains(str(csv_file)) == ["getacme.com", "tryacme.com"]


def test_read_domains_xlsx(tmp_path):
    openpyxl = pytest.importorskip("openpyxl")
    wb = openpyxl.Workbook()
    wb.active.title = "Overview"
    ws = wb.create_sheet("Domains")
    ws.append(["Acme | Domains & Mailboxes Plan"])
    ws.append([])
    ws.append(["#", "Domain", "Mailbox Provider"])
    ws.append([1, "getacme.com", "Google Workspace"])
    ws.append([2, "tryacme.com", "Microsoft 365"])
    path = tmp_path / "plan.xlsx"
    wb.save(path)
    assert read_domains(str(path)) == ["getacme.com", "tryacme.com"]

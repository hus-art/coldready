"""Run coldready against made-up DNS data, no network needed.

    python examples/offline_demo.py

Shows the three outcomes you will see in real audits: ready, ready with
warnings, and not ready (with the exact records to fix it).
"""
import base64
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from coldready import AuditOptions, audit_domains  # noqa: E402
from coldready.report import to_text  # noqa: E402
from coldready.resolver import FakeResolver  # noqa: E402


def fake_rsa_key(bits):
    """A syntactically valid RSA public key of the given size (not a real key)."""
    def tlv(tag, body):
        n = len(body)
        size = bytes([n]) if n < 128 else bytes([0x80 | ((n.bit_length() + 7) // 8)]) + n.to_bytes((n.bit_length() + 7) // 8, "big")
        return bytes([tag]) + size + body
    modulus = ((1 << (bits - 1)) | 1).to_bytes(bits // 8, "big")
    pkcs1 = tlv(0x30, tlv(0x02, b"\x00" + modulus) + tlv(0x02, b"\x01\x00\x01"))
    spki = tlv(0x30, tlv(0x30, bytes.fromhex("06092a864886f70d0101010500")) + tlv(0x03, b"\x00" + pkcs1))
    return "v=DKIM1; k=rsa; p=" + base64.b64encode(spki).decode()


DNS = FakeResolver({
    # getexample.com: Google Workspace, set up correctly
    ("MX", "getexample.com"): [(1, "smtp.google.com")],
    ("TXT", "getexample.com"): ["v=spf1 include:_spf.google.com ~all"],
    ("TXT", "google._domainkey.getexample.com"): [fake_rsa_key(2048)],
    ("TXT", "_dmarc.getexample.com"): ["v=DMARC1; p=none; rua=mailto:dmarc@example.com"],
    ("TXT", "_spf.google.com"): ["v=spf1 ip4:35.190.247.0/24 ~all"],
    # tryexample.com: works, but old 1024-bit key and no DMARC reports
    ("MX", "tryexample.com"): [(1, "smtp.google.com")],
    ("TXT", "tryexample.com"): ["v=spf1 include:_spf.google.com ~all"],
    ("TXT", "google._domainkey.tryexample.com"): [fake_rsa_key(1024)],
    ("TXT", "_dmarc.tryexample.com"): ["v=DMARC1; p=none"],
    # examplehq.com: Microsoft 365 mailboxes, SPF copied from a Google setup, no DKIM, no DMARC
    ("MX", "examplehq.com"): [(0, "examplehq-com.mail.protection.outlook.com")],
    ("TXT", "examplehq.com"): ["v=spf1 include:_spf.google.com ~all", "v=spf1 include:sendgrid.net -all"],
})

if __name__ == "__main__":
    reports = audit_domains(["getexample.com", "tryexample.com", "examplehq.com"], DNS, AuditOptions())
    print(to_text(reports))

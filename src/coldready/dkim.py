"""DKIM key discovery and key-size checks (RFC 6376)."""

from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass
from typing import Iterable, List, Optional, Tuple

from .resolver import DNSLookupError


@dataclass
class DkimKey:
    selector: str
    record: str
    key_type: str = "rsa"
    bits: Optional[int] = None
    revoked: bool = False
    error: Optional[str] = None


def parse_tags(record: str) -> dict:
    tags = {}
    for part in record.split(";"):
        if "=" in part:
            key, value = part.split("=", 1)
            tags[key.strip().lower()] = "".join(value.split())
    return tags


def _read_tlv(data: bytes, i: int) -> Tuple[int, bytes, int]:
    tag = data[i]
    length = data[i + 1]
    i += 2
    if length & 0x80:
        n = length & 0x7F
        length = int.from_bytes(data[i : i + n], "big")
        i += n
    return tag, data[i : i + length], i + length


def rsa_key_bits(der: bytes) -> Optional[int]:
    """Modulus size of an RSA public key in SubjectPublicKeyInfo or PKCS#1 form."""
    try:
        tag, content, _ = _read_tlv(der, 0)
        if tag != 0x30:
            return None
        first_tag, first, nxt = _read_tlv(content, 0)
        if first_tag == 0x30:  # SubjectPublicKeyInfo: AlgorithmIdentifier, BIT STRING
            bit_tag, bits, _ = _read_tlv(content, nxt)
            if bit_tag != 0x03:
                return None
            tag, content, _ = _read_tlv(bits[1:], 0)
            if tag != 0x30:
                return None
            first_tag, first, _ = _read_tlv(content, 0)
        if first_tag != 0x02:
            return None
        return int.from_bytes(first, "big").bit_length()
    except IndexError:
        return None


def parse_key(selector: str, record: str) -> DkimKey:
    tags = parse_tags(record)
    key = DkimKey(selector=selector, record=record, key_type=tags.get("k", "rsa").lower())
    p = tags.get("p", "")
    if p == "":
        key.revoked = True
        return key
    try:
        der = base64.b64decode(p, validate=True)
    except (binascii.Error, ValueError):
        key.error = "The p= value is not valid base64."
        return key
    if key.key_type == "rsa":
        key.bits = rsa_key_bits(der)
        if key.bits is None:
            key.error = "The p= value is not a readable RSA public key."
    elif key.key_type == "ed25519":
        key.bits = 256
    return key


def find_keys(domain: str, resolver, selectors: Iterable[str]) -> Tuple[List[DkimKey], List[str]]:
    """Look up each selector. Returns (keys found, lookup errors)."""
    keys: List[DkimKey] = []
    errors: List[str] = []
    seen = set()
    for selector in selectors:
        selector = selector.strip().lower()
        if not selector or selector in seen:
            continue
        seen.add(selector)
        try:
            records = resolver.txt(f"{selector}._domainkey.{domain}")
        except DNSLookupError as exc:
            errors.append(str(exc))
            continue
        for record in records:
            if "p=" in record.replace(" ", "").lower():
                keys.append(parse_key(selector, record))
                break
    return keys, errors

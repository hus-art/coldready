"""Test helpers: build DKIM keys of a given size without a crypto library."""

from __future__ import annotations

import base64


def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    body = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(body)]) + body


def _tlv(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(content)) + content


def _integer(value: int) -> bytes:
    body = value.to_bytes((value.bit_length() + 7) // 8 or 1, "big")
    if body[0] & 0x80:
        body = b"\x00" + body
    return _tlv(0x02, body)


RSA_OID = bytes.fromhex("06092a864886f70d0101010500")  # rsaEncryption + NULL


def rsa_public_key_b64(bits: int, spki: bool = True) -> str:
    modulus = (1 << (bits - 1)) | 1
    pkcs1 = _tlv(0x30, _integer(modulus) + _integer(65537))
    if not spki:
        return base64.b64encode(pkcs1).decode()
    der = _tlv(0x30, _tlv(0x30, RSA_OID) + _tlv(0x03, b"\x00" + pkcs1))
    return base64.b64encode(der).decode()


def dkim_record(bits: int = 2048) -> str:
    return f"v=DKIM1; k=rsa; p={rsa_public_key_b64(bits)}"

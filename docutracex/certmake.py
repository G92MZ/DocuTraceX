"""Make the local CA and the server certificate of the web service (run by ``certs.py``).

It needs ``cryptography``, which lives in the portable Python: the web service runs on the
machine's own Python, that only has the web packages. So this is a small program with nothing
of the app imported: ``python certmake.py <folder> <json>`` with ``{"names": [...], "ips": [...],
"new_ca": false}``.

- **CA**: P-256, ten years, only for server certificates and only (name constraints) for this
  machine's names and private addresses: were its key stolen, it could not pass for a public site.
- **Server certificate**: P-256, 397 days, with every name and address of the machine.
"""

from __future__ import annotations

import datetime as dt
import ipaddress
import json
import os
import sys
from pathlib import Path

PRIVATE = ("127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "100.64.0.0/10",
           "::1/128", "fc00::/7", "fe80::/10")
CA_DAYS, SERVER_DAYS = 3650, 397


def _write(p: Path, data: bytes, secret: bool = False) -> None:
    tmp = p.with_suffix(p.suffix + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0), 0o600 if secret else 0o644)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    os.replace(tmp, p)


def covered(ip: str, extra: list[str]) -> bool:
    a = ipaddress.ip_address(ip)
    return any(a in ipaddress.ip_network(n) for n in (*PRIVATE, *extra) if ipaddress.ip_network(n).version == a.version)


def make(folder: Path, names: list[str], ips: list[str], new_ca: bool = False) -> dict:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    folder.mkdir(parents=True, exist_ok=True)
    ca_crt, ca_key, meta_p = folder / "ca.crt", folder / "ca.key", folder / "tls.json"
    now = dt.datetime.now(dt.timezone.utc)
    try:
        meta = json.loads(meta_p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        meta = {}
    pem = serialization.Encoding.PEM

    def key_bytes(k) -> bytes:  # noqa: ANN001
        return k.private_bytes(pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())

    ca = key = None
    if not new_ca:
        try:
            ca = x509.load_pem_x509_certificate(ca_crt.read_bytes())
            key = serialization.load_pem_private_key(ca_key.read_bytes(), None)
            fits = (set(names) <= set(meta.get("ca_names") or []) and all(covered(i, meta.get("ca_nets") or []) for i in ips)
                    and ca.not_valid_after_utc - now > dt.timedelta(days=SERVER_DAYS)
                    and ca.public_key().public_numbers() == key.public_key().public_numbers())
            if not fits:
                ca = None
        except (OSError, ValueError):
            ca = None
    created = ca is None
    if ca is None:
        nets = [str(ipaddress.ip_network(i)) for i in ips if not covered(i, [])]     # a public address of its own
        key = ec.generate_private_key(ec.SECP256R1())
        subject = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "DocuTraceX"),
                             x509.NameAttribute(NameOID.COMMON_NAME, f"DocuTraceX local CA ({names[0]})"[:64])])
        permitted = [x509.DNSName(n) for n in names] \
            + [x509.IPAddress(ipaddress.ip_network(n)) for n in (*PRIVATE, *nets)]
        ca = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key())
              .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(days=1))
              .not_valid_after(now + dt.timedelta(days=CA_DAYS))
              .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
              .add_extension(x509.KeyUsage(digital_signature=False, content_commitment=False, key_encipherment=False,
                                           data_encipherment=False, key_agreement=False, key_cert_sign=True, crl_sign=True,
                                           encipher_only=False, decipher_only=False), critical=True)
              .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
              .add_extension(x509.NameConstraints(permitted_subtrees=permitted, excluded_subtrees=None), critical=True)
              .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
              .sign(key, hashes.SHA256()))
        _write(ca_key, key_bytes(key), secret=True)
        _write(ca_crt, ca.public_bytes(pem))
        meta = {"ca_names": names, "ca_nets": nets, "ca_until": ca.not_valid_after_utc.isoformat()}

    skey = ec.generate_private_key(ec.SECP256R1())
    until = now + dt.timedelta(days=SERVER_DAYS)
    crt = (x509.CertificateBuilder()
           .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, names[0][:64])])).issuer_name(ca.subject)
           .public_key(skey.public_key()).serial_number(x509.random_serial_number())
           .not_valid_before(now - dt.timedelta(days=1)).not_valid_after(until)
           .add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in names]
                                                      + [x509.IPAddress(ipaddress.ip_address(i)) for i in ips]), critical=False)
           .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
           .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False,
                                        data_encipherment=False, key_agreement=False, key_cert_sign=False, crl_sign=False,
                                        encipher_only=False, decipher_only=False), critical=True)
           .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
           .add_extension(x509.SubjectKeyIdentifier.from_public_key(skey.public_key()), critical=False)
           .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca.public_key()), critical=False)
           .sign(key, hashes.SHA256()))
    _write(folder / "server.key", key_bytes(skey), secret=True)
    _write(folder / "server.crt", crt.public_bytes(pem) + ca.public_bytes(pem))
    meta.update(names=names, ips=ips, until=until.isoformat())
    _write(meta_p, json.dumps(meta, indent=2).encode())
    return {**meta, "ca_created": created}


if __name__ == "__main__":
    req = json.loads(sys.argv[2])
    print(json.dumps(make(Path(sys.argv[1]), req["names"], req["ips"], bool(req.get("new_ca")))))

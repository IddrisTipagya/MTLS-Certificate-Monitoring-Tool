"""Generate FAKE demo certificates for the file scanner.

Usage:
    .venv/bin/python scripts/generate_sample_certs.py [--out DIR]

All certificates are self-signed and use reserved *.example.test names.
Private keys are created in memory only and are never written to disk.
Expiry dates are relative to "now", so re-run this before a demo to get
the expected statuses (healthy, warning, critical, expired).
"""
import argparse
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

# Project root (the Cert_monitor folder), one level above scripts/.
PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_OUT = PROJECT_ROOT / "sample_certs"

# Extra 12 hours so "25 days" still shows as 25 (days are rounded down).
HALF_DAY = timedelta(hours=12)


def _make_cert(common_name: str, days_valid: float, san_names: list[str] | None = None,
               is_ca: bool = False) -> x509.Certificate:
    """Build one self-signed certificate that expires `days_valid` days from now.

    A negative days_valid gives a certificate that is already expired.
    """
    key = ec.generate_private_key(ec.SECP256R1())  # EC P-256 key, kept in memory only
    name = x509.Name([
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Demo Org (fake)"),
        x509.NameAttribute(NameOID.COMMON_NAME, common_name),
    ])
    now = datetime.now(timezone.utc)
    not_after = now + timedelta(days=days_valid) + HALF_DAY  # expiry date
    not_before = min(now, not_after) - timedelta(days=30)  # start date, always before expiry

    builder = (
        x509.CertificateBuilder()
        .subject_name(name)  # self-signed: subject ...
        .issuer_name(name)  # ... and issuer are the same
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(x509.BasicConstraints(ca=is_ca, path_length=None), critical=True)
    )
    if san_names:  # optional Subject Alternative Names (extra host names)
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(n) for n in san_names]), critical=False
        )
    return builder.sign(key, hashes.SHA256())  # sign with the in-memory key; key is then discarded


def _pem(cert: x509.Certificate) -> bytes:
    """Certificate as PEM text (base64 between BEGIN/END lines)."""
    return cert.public_bytes(serialization.Encoding.PEM)


def _der(cert: x509.Certificate) -> bytes:
    """Certificate as DER (raw binary)."""
    return cert.public_bytes(serialization.Encoding.DER)


def generate_sample_certs(out_dir: Path) -> list[Path]:
    """Write the demo certificate files into out_dir and return their paths."""
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    # file name -> file content (bytes)
    files: dict[str, bytes] = {
        # 365 days left -> healthy
        "healthy.pem": _pem(_make_cert("healthy.example.test", 365)),
        # 25 days left -> warning (PEM content with a .crt extension)
        "warning.crt": _pem(_make_cert("warning.example.test", 25)),
        # 7 days left -> critical (binary DER with a .cer extension)
        "critical.cer": _der(_make_cert("critical.example.test", 7)),
        # expired 10 days ago -> expired (DER)
        "expired.der": _der(_make_cert("expired.example.test", -10)),
        # 200 days left, several host names in the SAN extension
        "san-multi.pem": _pem(_make_cert(
            "demo.example.test", 200,
            san_names=["demo.example.test", "www.example.test", "api.example.test", "*.example.test"],
        )),
        # Two certificates in one file: a leaf and a long-lived root CA
        "bundle.pem": _pem(_make_cert("bundle-leaf.example.test", 60))
        + _pem(_make_cert("Demo Root CA", 3650, is_ca=True)),
        # Not a certificate at all -> shows error handling
        "not_a_cert.pem": b"This is a plain text file, not a certificate.\n",
    }

    written = []
    for file_name, content in files.items():
        path = out_dir / file_name
        path.write_bytes(content)  # overwrite old demo files
        written.append(path)
    return written


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate fake demo certificates.")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT, help="output folder")
    args = parser.parse_args()
    for path in generate_sample_certs(args.out):
        print(f"wrote {path}")


if __name__ == "__main__":
    main()

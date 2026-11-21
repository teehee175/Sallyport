"""Password hashing, secret sealing and small crypto helpers."""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
from pathlib import Path
from typing import Optional, Tuple

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

from . import paths

_ph = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=1)
# Equalises timing for unknown usernames.
_DUMMY_HASH = _ph.hash("sallyport-dummy-password")


def hash_password(pw: str) -> str:
    return _ph.hash(pw)


def verify_password(stored: Optional[str], pw: str) -> bool:
    try:
        return _ph.verify(stored or _DUMMY_HASH, pw) and stored is not None
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def needs_rehash(stored: str) -> bool:
    try:
        return _ph.check_needs_rehash(stored)
    except InvalidHashError:
        return True


def token(nbytes: int = 32) -> str:
    return secrets.token_urlsafe(nbytes)


def sha256(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def consteq(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode(), b.encode())


# Sealed secrets: DNS-provider credentials are encrypted to the root agent's X25519 key.
# The unprivileged web process holds only the public key, so it can store but never read them.


def generate_agent_keypair(priv_path: Path = paths.AGENT_PRIVATE_KEY,
                           pub_path: Path = paths.AGENT_PUBLIC_KEY) -> None:
    from nacl.public import PrivateKey

    if priv_path.exists():
        return
    key = PrivateKey.generate()
    priv_path.parent.mkdir(parents=True, exist_ok=True)
    priv_path.write_bytes(base64.b64encode(bytes(key)))
    priv_path.chmod(0o600)
    pub_path.write_bytes(base64.b64encode(bytes(key.public_key)))
    pub_path.chmod(0o644)


def seal(plaintext: str, pub_path: Path = paths.AGENT_PUBLIC_KEY) -> str:
    from nacl.public import PublicKey, SealedBox

    pub = PublicKey(base64.b64decode(pub_path.read_bytes().strip()))
    return base64.b64encode(SealedBox(pub).encrypt(plaintext.encode())).decode()


def unseal(ciphertext: str, priv_path: Path = paths.AGENT_PRIVATE_KEY) -> str:
    from nacl.public import PrivateKey, SealedBox

    priv = PrivateKey(base64.b64decode(priv_path.read_bytes().strip()))
    return SealedBox(priv).decrypt(base64.b64decode(ciphertext)).decode()


# App-key encryption for TOTP secrets, which the web process itself must read.


def _fernet(secret_key: str):
    from cryptography.fernet import Fernet

    digest = hashlib.sha256(("sallyport-fernet:" + secret_key).encode()).digest()
    return Fernet(base64.urlsafe_b64encode(digest))


def encrypt(secret_key: str, plaintext: str) -> str:
    return _fernet(secret_key).encrypt(plaintext.encode()).decode()


def decrypt(secret_key: str, ciphertext: str) -> str:
    return _fernet(secret_key).decrypt(ciphertext.encode()).decode()


def make_self_signed(cert_path: Path, key_path: Path, common_name: str,
                     dns_names=(), ip_addrs=(), days: int = 825) -> Tuple[Path, Path]:
    import datetime as dt
    import ipaddress

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, common_name[:64]),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Sallyport"),
    ])
    sans = [x509.DNSName(d) for d in dns_names]
    sans += [x509.IPAddress(ipaddress.ip_address(i)) for i in ip_addrs]
    now = dt.datetime.now(dt.timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
    )
    if sans:
        builder = builder.add_extension(x509.SubjectAlternativeName(sans), critical=False)
    cert = builder.sign(key, hashes.SHA256())
    cert_path.parent.mkdir(parents=True, exist_ok=True)
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    key_path.chmod(0o600)
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    cert_path.chmod(0o644)
    return cert_path, key_path


def cert_info(cert_path: Path) -> dict:
    """Return {not_after, issuer, subject, sans} for a PEM certificate (first in chain)."""
    from cryptography import x509

    data = cert_path.read_bytes()
    cert = x509.load_pem_x509_certificate(data)
    try:
        sans = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        names = [str(v) for v in sans.get_values_for_type(x509.DNSName)]
        names += [str(v) for v in sans.get_values_for_type(x509.IPAddress)]
    except x509.ExtensionNotFound:
        names = []
    not_after = getattr(cert, "not_valid_after_utc", None)
    if not_after is None:  # cryptography < 42
        import datetime as dt

        not_after = cert.not_valid_after.replace(tzinfo=dt.timezone.utc)
    return {
        "not_after": not_after,
        "issuer": cert.issuer.rfc4514_string(),
        "subject": cert.subject.rfc4514_string(),
        "sans": names,
    }


from datetime import datetime, timedelta
from getpass import getpass
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

ca_dir = Path("certs/cipherlink_ca")
key_path = ca_dir / "cipherlink_root_ca_key.pem"
cert_path = ca_dir / "cipherlink_root_ca.crt"

if key_path.exists() or cert_path.exists():
    raise FileExistsError("CA files already exist. Nothing overwritten.")

password = getpass("Enter CA private-key password (minimum 16 characters): ")
confirm = getpass("Confirm password: ")

if len(password) < 16:
    raise ValueError("Password must contain at least 16 characters.")

if password != confirm:
    raise ValueError("Passwords do not match.")

print("Generating RSA-4096 CA key...")

private_key = rsa.generate_private_key(
    public_exponent=65537,
    key_size=4096
)

subject = x509.Name([
    x509.NameAttribute(NameOID.COUNTRY_NAME, "NP"),
    x509.NameAttribute(NameOID.ORGANIZATION_NAME, "CipherLink"),
    x509.NameAttribute(
        NameOID.COMMON_NAME,
        "CipherLink Root Certificate Authority"
    )
])

now = datetime.utcnow()

certificate = (
    x509.CertificateBuilder()
    .subject_name(subject)
    .issuer_name(subject)
    .public_key(private_key.public_key())
    .serial_number(x509.random_serial_number())
    .not_valid_before(now)
    .not_valid_after(now + timedelta(days=3650))
    .add_extension(
        x509.BasicConstraints(ca=True, path_length=0),
        critical=True
    )
    .add_extension(
        x509.KeyUsage(
            digital_signature=False,
            content_commitment=False,
            key_encipherment=False,
            data_encipherment=False,
            key_agreement=False,
            key_cert_sign=True,
            crl_sign=True,
            encipher_only=None,
            decipher_only=None
        ),
        critical=True
    )
    .add_extension(
        x509.SubjectKeyIdentifier.from_public_key(
            private_key.public_key()
        ),
        critical=False
    )
    .sign(private_key, hashes.SHA256())
)

key_bytes = private_key.private_bytes(
    encoding=serialization.Encoding.PEM,
    format=serialization.PrivateFormat.PKCS8,
    encryption_algorithm=serialization.BestAvailableEncryption(
        password.encode("utf-8")
    )
)

cert_bytes = certificate.public_bytes(serialization.Encoding.PEM)

key_path.write_bytes(key_bytes)
cert_path.write_bytes(cert_bytes)

key_path.chmod(0o600)
cert_path.chmod(0o644)

print("\n[SUCCESS] CipherLink Root CA created.")
print("CA certificate:", cert_path)
print("CA private key:", key_path)

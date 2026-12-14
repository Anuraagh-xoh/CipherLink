
from datetime import datetime, timedelta
from getpass import getpass
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from app import create_app
from app.models import User

CA_KEY_PATH = Path("certs/cipherlink_ca/cipherlink_root_ca_key.pem")
CA_CERT_PATH = Path("certs/cipherlink_ca/cipherlink_root_ca.crt")
USER_CERT_DIR = Path("certs/cipherlink_users")

def main():
    app = create_app()

    if not CA_KEY_PATH.exists() or not CA_CERT_PATH.exists():
        raise FileNotFoundError("CipherLink Root CA files are missing.")

    password = getpass("Enter CipherLink CA private-key password: ")

    ca_private_key = serialization.load_pem_private_key(
        CA_KEY_PATH.read_bytes(),
        password=password.encode("utf-8")
    )

    ca_certificate = x509.load_pem_x509_certificate(
        CA_CERT_PATH.read_bytes()
    )

    if ca_private_key.public_key().public_numbers() != (
        ca_certificate.public_key().public_numbers()
    ):
        raise ValueError("CA private key does not match CA certificate.")

    if not isinstance(ca_private_key, rsa.RSAPrivateKey):
        raise TypeError("Expected an RSA CA private key.")

    USER_CERT_DIR.mkdir(parents=True, exist_ok=True)
    USER_CERT_DIR.chmod(0o700)

    with app.app_context():
        users = User.query.order_by(User.id).all()

        print(f"\nFound {len(users)} registered users.")
        issued = 0
        skipped = 0

        for user in users:
            cert_path = USER_CERT_DIR / f"user_{user.id}_certificate.pem"

            if cert_path.exists():
                print(f"[SKIPPED] User ID {user.id}: certificate already exists.")
                skipped += 1
                continue

            user_public_key = serialization.load_pem_public_key(
                user.public_key.encode("utf-8")
            )

            if not isinstance(user_public_key, rsa.RSAPublicKey):
                raise TypeError(
                    f"User ID {user.id} does not have an RSA public key."
                )

            subject = x509.Name([
                x509.NameAttribute(NameOID.COUNTRY_NAME, "NP"),
                x509.NameAttribute(
                    NameOID.ORGANIZATION_NAME, "CipherLink"
                ),
                x509.NameAttribute(
                    NameOID.COMMON_NAME, user.username
                ),
                x509.NameAttribute(
                    NameOID.EMAIL_ADDRESS, user.email
                )
            ])

            now = datetime.utcnow()

            certificate = (
                x509.CertificateBuilder()
                .subject_name(subject)
                .issuer_name(ca_certificate.subject)
                .public_key(user_public_key)
                .serial_number(x509.random_serial_number())
                .not_valid_before(now)
                .not_valid_after(now + timedelta(days=365))
                .add_extension(
                    x509.BasicConstraints(
                        ca=False,
                        path_length=None
                    ),
                    critical=True
                )
                .add_extension(
                    x509.KeyUsage(
                        digital_signature=True,
                        content_commitment=True,
                        key_encipherment=True,
                        data_encipherment=False,
                        key_agreement=False,
                        key_cert_sign=False,
                        crl_sign=False,
                        encipher_only=None,
                        decipher_only=None
                    ),
                    critical=True
                )
                .add_extension(
                    x509.SubjectKeyIdentifier.from_public_key(
                        user_public_key
                    ),
                    critical=False
                )
                .add_extension(
                    x509.AuthorityKeyIdentifier.from_issuer_public_key(
                        ca_private_key.public_key()
                    ),
                    critical=False
                )
                .add_extension(
                    x509.SubjectAlternativeName([
                        x509.RFC822Name(user.email)
                    ]),
                    critical=False
                )
                .sign(ca_private_key, hashes.SHA256())
            )

            cert_path.write_bytes(
                certificate.public_bytes(serialization.Encoding.PEM)
            )
            cert_path.chmod(0o644)

            print(
                f"[ISSUED] User ID {user.id}: "
                f"{cert_path.name}"
            )
            issued += 1

        print("\n===== CERTIFICATE ISSUANCE SUMMARY =====")
        print("Registered users:", len(users))
        print("New certificates issued:", issued)
        print("Existing certificates skipped:", skipped)
        print("Certificate directory:", USER_CERT_DIR)


if __name__ == "__main__":
    main()


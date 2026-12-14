
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.x509.oid import NameOID

from app import create_app, db
from app.models import User


CA_CERT_PATH = Path("certs/cipherlink_ca/cipherlink_root_ca.crt")
CERT_DIR = Path("certs/cipherlink_users")


def main():
    app = create_app()

    if not CA_CERT_PATH.exists():
        raise FileNotFoundError("Root CA certificate not found.")

    ca_cert = x509.load_pem_x509_certificate(
        CA_CERT_PATH.read_bytes()
    )

    ca_public_key = ca_cert.public_key()

    if not isinstance(ca_public_key, rsa.RSAPublicKey):
        raise TypeError("Root CA must use an RSA public key.")

    imported = 0

    with app.app_context():
        try:
            users = User.query.order_by(User.id).all()

            print(f"\nFound {len(users)} registered users.")

            for user in users:
                cert_path = CERT_DIR / (
                    f"user_{user.id}_certificate.pem"
                )

                if not cert_path.exists():
                    raise FileNotFoundError(
                        f"Certificate missing for user {user.id}"
                    )

                certificate = x509.load_pem_x509_certificate(
                    cert_path.read_bytes()
                )

                # Verify certificate signature against Root CA
                ca_public_key.verify(
                    certificate.signature,
                    certificate.tbs_certificate_bytes,
                    padding.PKCS1v15(),
                    certificate.signature_hash_algorithm
                )

                # Verify certificate public key matches database key
                cert_public_key = certificate.public_key()

                db_public_key = serialization.load_pem_public_key(
                    user.public_key.encode("utf-8")
                )

                if cert_public_key.public_numbers() != (
                    db_public_key.public_numbers()
                ):
                    raise ValueError(
                        f"Public key mismatch for user {user.id}"
                    )

                # Verify certificate identity
                common_name = certificate.subject.get_attributes_for_oid(
                    NameOID.COMMON_NAME
                )[0].value

                email = certificate.subject.get_attributes_for_oid(
                    NameOID.EMAIL_ADDRESS
                )[0].value

                if common_name != user.username or email != user.email:
                    raise ValueError(
                        f"Identity mismatch for user {user.id}"
                    )

                if user.certificate_pem:
                    raise ValueError(
                        f"User {user.id} already has a stored certificate."
                    )

                user.certificate_pem = certificate.public_bytes(
                    serialization.Encoding.PEM
                ).decode("utf-8")

                print(
                    f"[IMPORTED] User ID {user.id}: {user.username}"
                )

                imported += 1

            db.session.commit()

            print("\n===== IMPORT SUMMARY =====")
            print("Users found:", len(users))
            print("Certificates imported:", imported)
            print("[SUCCESS] All certificates stored in database.")

        except Exception:
            db.session.rollback()
            raise


if __name__ == "__main__":
    main()

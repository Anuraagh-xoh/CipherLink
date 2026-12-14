
from datetime import datetime
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from app import create_app
from app.models import User

CA_CERT_PATH = Path("certs/cipherlink_ca/cipherlink_root_ca.crt")
CERT_DIR = Path("certs/cipherlink_users")


def verify_certificate_signature(cert, ca_cert):
    ca_public_key = ca_cert.public_key()

    if not isinstance(ca_public_key, rsa.RSAPublicKey):
        raise ValueError("CA public key is not RSA.")

    ca_public_key.verify(
        cert.signature,
        cert.tbs_certificate_bytes,
        padding.PKCS1v15(),
        cert.signature_hash_algorithm
    )


def main():
    app = create_app()

    ca_cert = x509.load_pem_x509_certificate(
        CA_CERT_PATH.read_bytes()
    )

    now = datetime.utcnow()

    passed = 0
    failed = 0

    with app.app_context():
        users = User.query.order_by(User.id).all()

        print("\n===== CIPHERLINK CERTIFICATE VALIDATION =====")

        for user in users:
            cert_path = CERT_DIR / f"user_{user.id}_certificate.pem"

            try:
                cert = x509.load_pem_x509_certificate(
                    cert_path.read_bytes()
                )

                # 1. Verify CA signature
                verify_certificate_signature(cert, ca_cert)

                # 2. Verify issuer
                if cert.issuer != ca_cert.subject:
                    raise ValueError("Incorrect certificate issuer.")

                # 3. Verify validity period
                if not (cert.not_valid_before <= now <= cert.not_valid_after):
                    raise ValueError("Certificate is expired or not yet valid.")

                # 4. Verify user identity
                common_name = cert.subject.get_attributes_for_oid(
                    x509.NameOID.COMMON_NAME
                )[0].value

                email = cert.subject.get_attributes_for_oid(
                    x509.NameOID.EMAIL_ADDRESS
                )[0].value

                if common_name != user.username:
                    raise ValueError("Username does not match.")

                if email != user.email:
                    raise ValueError("Email does not match.")

                # 5. Verify public key matches database
                certificate_key = cert.public_key()
                database_key = serialization.load_pem_public_key(
                    user.public_key.encode("utf-8")
                )

                if certificate_key.public_numbers() != database_key.public_numbers():
                    raise ValueError("Public key mismatch.")

                # 6. Verify certificate is not a CA
                constraints = cert.extensions.get_extension_for_class(
                    x509.BasicConstraints
                ).value

                if constraints.ca:
                    raise ValueError("User certificate must not be a CA.")

                print(
                    f"[PASS] User ID {user.id} | "
                    f"{user.username} | "
                    "Signature, identity, validity and key match"
                )
                passed += 1

            except Exception as error:
                print(
                    f"[FAIL] User ID {user.id} | "
                    f"{user.username} | {error}"
                )
                failed += 1

    print("\n===== VALIDATION SUMMARY =====")
    print("Certificates checked:", passed + failed)
    print("Passed:", passed)
    print("Failed:", failed)

    if failed:
        raise SystemExit("Certificate validation needs attention.")

    print("\n[SUCCESS] All user certificates passed validation.")


if __name__ == "__main__":
    main()

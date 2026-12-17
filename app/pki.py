
from datetime import datetime, timezone
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.x509.oid import NameOID


# CipherLink trusted Root CA certificate
BASE_DIR = Path(__file__).resolve().parent.parent

CA_CERT_PATH = (
    BASE_DIR / "certs" / "cipherlink_ca" / "cipherlink_root_ca.crt"
)


def load_root_ca():
    """Load the trusted CipherLink Root CA certificate."""

    if not CA_CERT_PATH.exists():
        raise FileNotFoundError("CipherLink Root CA certificate not found.")

    return x509.load_pem_x509_certificate(
        CA_CERT_PATH.read_bytes()
    )


def validate_user_certificate(user):
    """
    Validate a user's X.509 certificate.

    Checks:
    - Certificate exists.
    - Certificate signature is valid under CipherLink Root CA.
    - Certificate is currently valid.
    - Certificate belongs to the database user.
    - Certificate public key matches the registered public key.
    - Certificate is not a CA certificate.
    - Certificate permits digital signatures.

    Returns the trusted RSA public key if valid.
    Returns None if validation fails.
    """

    try:
        if not user.certificate_pem:
            raise ValueError("User certificate is missing.")
        # Reject revoked user certificates.
        if user.certificate_revoked:
            raise ValueError("User certificate has been revoked.")

        ca_certificate = load_root_ca()

        certificate = x509.load_pem_x509_certificate(
            user.certificate_pem.encode("utf-8")
        )

        # Check that the certificate was issued by our Root CA.
        if certificate.issuer != ca_certificate.subject:
            raise ValueError("Untrusted certificate issuer.")

        # Verify the certificate signature using the CA public key.
        ca_public_key = ca_certificate.public_key()

        if not isinstance(ca_public_key, rsa.RSAPublicKey):
            raise TypeError("CipherLink Root CA must use RSA.")

        ca_public_key.verify(
            certificate.signature,
            certificate.tbs_certificate_bytes,
            padding.PKCS1v15(),
            certificate.signature_hash_algorithm
        )

        # Check certificate validity period (cryptography 41 compatible).
        now = datetime.now(timezone.utc).replace(tzinfo=None)

        if not (
            certificate.not_valid_before
            <= now
            <= certificate.not_valid_after
        ):
            raise ValueError("Certificate has expired or is not yet valid.")

        # Check certificate identity.
        common_names = certificate.subject.get_attributes_for_oid(
            NameOID.COMMON_NAME
        )

        emails = certificate.subject.get_attributes_for_oid(
            NameOID.EMAIL_ADDRESS
        )

        if not common_names or common_names[0].value != user.username:
            raise ValueError("Certificate username does not match.")

        if not emails or emails[0].value != user.email:
            raise ValueError("Certificate email does not match.")

        # Check certificate Basic Constraints.
        basic_constraints = certificate.extensions.get_extension_for_class(
            x509.BasicConstraints
        ).value

        if basic_constraints.ca:
            raise ValueError("User certificate must not be a CA certificate.")

        # Check Key Usage.
        key_usage = certificate.extensions.get_extension_for_class(
            x509.KeyUsage
        ).value

        if not key_usage.digital_signature:
            raise ValueError("Certificate does not permit digital signatures.")

        # Load the public key registered in the database.
        database_public_key = serialization.load_pem_public_key(
            user.public_key.encode("utf-8")
        )

        certificate_public_key = certificate.public_key()

        if not isinstance(certificate_public_key, rsa.RSAPublicKey):
            raise TypeError("User certificate must contain an RSA key.")

        if not isinstance(database_public_key, rsa.RSAPublicKey):
            raise TypeError("Registered user key must be RSA.")

        # Confirm both public keys are identical.
        if (
            certificate_public_key.public_numbers()
            != database_public_key.public_numbers()
        ):
            raise ValueError("Certificate public key does not match database key.")

        return certificate_public_key

    except Exception as error:
        print(f"[PKI VALIDATION FAILED] User ID {user.id}: {error}")
        return None


import hashlib
import os
import base64

from flask import current_app

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding as asym_padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import padding as sym_padding
from cryptography.hazmat.backends import default_backend


# ==========================================================
# 1. AES SYMMETRIC KEY GENERATION
# ==========================================================

def generate_symmetric_key():
    """Generate a random 256-bit AES key."""
    current_app.logger.debug("Generating AES-256 key")
    return os.urandom(32)


# ==========================================================
# 2. RSA-OAEP ENCRYPTION HELPER
# ==========================================================

def rsa_encrypt_key(symmetric_key, public_key):
    """Encrypt AES key using RSA-OAEP with SHA-256."""

    return public_key.encrypt(
        symmetric_key,
        asym_padding.OAEP(
            mgf=asym_padding.MGF1(
                algorithm=hashes.SHA256()
            ),
            algorithm=hashes.SHA256(),
            label=None
        )
    )


# ==========================================================
# 3. RSA-OAEP DECRYPTION HELPER
# ==========================================================

def rsa_decrypt_key(encrypted_key, private_key):
    """Decrypt AES key using RSA private key."""

    return private_key.decrypt(
        encrypted_key,
        asym_padding.OAEP(
            mgf=asym_padding.MGF1(
                algorithm=hashes.SHA256()
            ),
            algorithm=hashes.SHA256(),
            label=None
        )
    )


# ==========================================================
# 4. MESSAGE ENCRYPTION - AES-256-GCM
# ==========================================================


def encrypt_message(message, public_key, sender_public_key=None):
    """
    Encrypt a message using AES-256-GCM.

    The AES key is protected using RSA-OAEP.

    public_key:
        Recipient's RSA public key.

    sender_public_key:
        Optional sender's RSA public key.
        Including it allows the sender to decrypt
        their own sent messages.
    """

    try:
        current_app.logger.debug("Starting AES-GCM encryption")

        # Generate a random AES-256 key
        symmetric_key = generate_symmetric_key()

        # Generate a unique 12-byte nonce
        nonce = os.urandom(12)

        # Additional authenticated data
        aad = b"CipherLink:CLG1"

        # Encrypt the message using AES-GCM
        ciphertext = AESGCM(symmetric_key).encrypt(
            nonce,
            message.encode("utf-8"),
            aad
        )

        # Encrypt AES key for recipient
        encrypted_keys = [
            rsa_encrypt_key(symmetric_key, public_key)
        ]

        # Also encrypt AES key for sender
        if sender_public_key is not None:
            encrypted_keys.append(
                rsa_encrypt_key(
                    symmetric_key,
                    sender_public_key
                )
            )

        # Build versioned message format
        combined = b"CLG1" + nonce
        combined += bytes([len(encrypted_keys)])

        for encrypted_key in encrypted_keys:
            combined += len(encrypted_key).to_bytes(2, "big")
            combined += encrypted_key

        combined += ciphertext

        result = base64.b64encode(combined).decode("utf-8")

        current_app.logger.info(
            "AES-GCM message encrypted successfully"
        )

        return result

    except Exception:
        current_app.logger.exception("Message encryption failed")
        raise

# ==========================================================
# 5. MESSAGE DECRYPTION - AES-GCM AND LEGACY AES-CBC
# ==========================================================

def decrypt_message(encrypted_message, private_key):
    """
    Decrypt CipherLink messages.

    CLG1 = New AES-256-GCM format.
    Legacy = Previous AES-CBC format.

    This keeps older encrypted messages readable.
    """

    try:
        current_app.logger.debug("Starting message decryption")

        combined = base64.b64decode(
            encrypted_message.encode("utf-8"),
            validate=True
        )

        # --------------------------------------------------
        # NEW FORMAT: AES-256-GCM
        # --------------------------------------------------

        if combined.startswith(b"CLG1"):

            position = 4

            # Read nonce
            if len(combined) < position + 13:
                raise ValueError("Invalid GCM message format")

            nonce = combined[position:position + 12]
            position += 12

            # Read number of encrypted AES keys
            key_count = combined[position]
            position += 1

            if key_count < 1:
                raise ValueError("No encrypted AES keys found")


            symmetric_key = None

            # Read all encrypted AES keys
            for _ in range(key_count):

                if position + 2 > len(combined):
                    raise ValueError("Invalid encrypted key header")

                key_length = int.from_bytes(
                    combined[position:position + 2],
                    "big"
                )
                position += 2

                if (
                    key_length != private_key.key_size // 8
                    or position + key_length > len(combined)
                ):
                    raise ValueError("Invalid RSA encrypted key length")

                encrypted_key = combined[
                    position:position + key_length
                ]

                position += key_length

                try:
                    candidate_key = rsa_decrypt_key(
                        encrypted_key,
                        private_key
                    )

                    if symmetric_key is None:
                        symmetric_key = candidate_key

                except ValueError:
                    continue

            if symmetric_key is None:
                raise ValueError(
                    "No matching private key found"
                )

            if len(symmetric_key) != 32:
                raise ValueError("Invalid AES-256 key")

            ciphertext = combined[position:]

            if len(ciphertext) < 16:
                raise ValueError("Invalid AES-GCM ciphertext")

            # AES-GCM automatically verifies authentication tag
            aes = AESGCM(symmetric_key)

            plaintext = aes.decrypt(
                nonce,
                ciphertext,
                b"CipherLink:CLG1"
            )

            current_app.logger.info(
                "AES-GCM message decrypted successfully"
            )

            return plaintext.decode("utf-8")

        # --------------------------------------------------
        # OLD FORMAT: AES-CBC (BACKWARD COMPATIBILITY)
        # --------------------------------------------------

        else:

            key_length = private_key.key_size // 8

            if len(combined) < 16 + key_length + 16:
                raise ValueError("Invalid legacy message format")

            # Extract IV
            iv = combined[:16]

            # Extract encrypted AES key
            encrypted_key = combined[
                16:16 + key_length
            ]

            # Extract ciphertext
            ciphertext = combined[
                16 + key_length:
            ]

            if len(ciphertext) % 16 != 0:
                raise ValueError("Invalid AES-CBC ciphertext")

            # Decrypt AES key
            symmetric_key = rsa_decrypt_key(
                encrypted_key,
                private_key
            )

            if len(symmetric_key) != 32:
                raise ValueError("Invalid legacy AES key")

            # Decrypt AES-CBC message
            cipher = Cipher(
                algorithms.AES(symmetric_key),
                modes.CBC(iv),
                backend=default_backend()
            )

            decryptor = cipher.decryptor()

            padded_message = (
                decryptor.update(ciphertext)
                + decryptor.finalize()
            )

            # Remove PKCS7 padding
            unpadder = sym_padding.PKCS7(128).unpadder()

            plaintext = (
                unpadder.update(padded_message)
                + unpadder.finalize()
            )

            current_app.logger.warning(
                "Legacy AES-CBC message decrypted. "
                "This format does not provide authentication."
            )

            return plaintext.decode("utf-8")

    except Exception:
        current_app.logger.exception("Message decryption failed")
        raise


# ==========================================================
# 6. DIGITAL SIGNATURE GENERATION
# ==========================================================

def sign_data(data, private_key):
    """Sign message data using RSA-PSS and SHA-256."""

    try:

        if isinstance(data, str):
            data_bytes = data.encode("utf-8")
        else:
            data_bytes = data

        signature = private_key.sign(
            data_bytes,
            asym_padding.PSS(
                mgf=asym_padding.MGF1(hashes.SHA256()),
                salt_length=asym_padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )

        return base64.b64encode(signature).decode("utf-8")

    except Exception:
        current_app.logger.exception("Digital signature generation failed")
        raise


# ==========================================================
# 7. DIGITAL SIGNATURE VERIFICATION
# ==========================================================

def verify_signature(data, signature, public_key):
    """Verify RSA-PSS digital signature using SHA-256."""

    try:

        if isinstance(data, str):
            data_bytes = data.encode("utf-8")
        else:
            data_bytes = data

        if isinstance(signature, str):
            signature_bytes = base64.b64decode(
                signature,
                validate=True
            )
        else:
            signature_bytes = signature

        public_key.verify(
            signature_bytes,
            data_bytes,
            asym_padding.PSS(
                mgf=asym_padding.MGF1(hashes.SHA256()),
                salt_length=asym_padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )

        current_app.logger.info("Digital signature verified successfully")

        return True

    except Exception:
        current_app.logger.warning("Digital signature verification failed")
        return False


# ==========================================================
# 8. FILE SIGNATURE GENERATION
# ==========================================================

def sign_file(file_data, private_key):
    """Sign file data using RSA-PSS."""

    try:

        signature = private_key.sign(
            file_data,
            asym_padding.PSS(
                mgf=asym_padding.MGF1(hashes.SHA256()),
                salt_length=asym_padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )

        return base64.b64encode(signature).decode("utf-8")

    except Exception:
        current_app.logger.exception("File signing failed")
        raise


# ==========================================================
# 9. FILE SIGNATURE VERIFICATION
# ==========================================================

def verify_file_signature(file_data, signature, public_key):
    """Verify an RSA-PSS file signature."""

    try:

        signature_bytes = base64.b64decode(
            signature.encode("utf-8")
            if isinstance(signature, str)
            else signature,
            validate=True
        )

        public_key.verify(
            signature_bytes,
            file_data,
            asym_padding.PSS(
                mgf=asym_padding.MGF1(hashes.SHA256()),
                salt_length=asym_padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )

        current_app.logger.info("File signature verified successfully")

        return True

    except Exception:
        current_app.logger.warning("File signature verification failed")
        return False

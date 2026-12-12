
from app import create_app
from app.auth.utils import (
    generate_symmetric_key,
    rsa_encrypt_key,
    rsa_decrypt_key,
    encrypt_message,
    decrypt_message
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric import rsa
import os
import base64

app = create_app()

with app.app_context():

    # TEST 1: RSA-OAEP key wrapping
    print("\nTEST 1: RSA-OAEP key wrapping")

    alice_private = rsa.generate_private_key(
        public_exponent=65537, key_size=2048
    )
    bob_private = rsa.generate_private_key(
        public_exponent=65537, key_size=2048
    )

    alice_public = alice_private.public_key()
    bob_public = bob_private.public_key()

    aes_key = generate_symmetric_key()

    encrypted_key = rsa_encrypt_key(aes_key, bob_public)
    decrypted_key = rsa_decrypt_key(encrypted_key, bob_private)

    assert aes_key == decrypted_key
    print("PASS: RSA correctly protects and recovers the AES key.")

    # TEST 2: Direct AES-GCM
    print("\nTEST 2: Direct AES-GCM")

    nonce = os.urandom(12)
    aad = b"CipherLink:CLG1"
    message = "Hello CipherLink!"

    ciphertext = AESGCM(aes_key).encrypt(
        nonce, message.encode("utf-8"), aad
    )

    recovered = AESGCM(decrypted_key).decrypt(
        nonce, ciphertext, aad
    )

    assert recovered.decode("utf-8") == message
    print("PASS: AES-GCM encryption and decryption work.")

    # TEST 3: Complete CipherLink functions
    print("\nTEST 3: Complete CipherLink functions")

    encrypted = encrypt_message(
        message,
        bob_public,
        alice_public
    )

    bob_result = decrypt_message(encrypted, bob_private)
    alice_result = decrypt_message(encrypted, alice_private)

    # Verify both users can decrypt the message
    assert bob_result == message
    assert alice_result == message

    print("PASS: Bob successfully decrypted the message.")
    print("PASS: Alice successfully decrypted the message.")

    # DIAGNOSTIC: Inspect the encrypted message format
    print("\nDIAGNOSTIC: Inspecting encrypted message")

    combined = base64.b64decode(encrypted)

    print("Format header:", combined[:4])
    print("Total message bytes:", len(combined))

    position = 4

    nonce = combined[position:position + 12]
    position += 12

    key_count = combined[position]
    position += 1

    print("Encrypted AES keys:", key_count)

    recovered_key = None

    # Read all encrypted AES keys
    for index in range(key_count):

        key_length = int.from_bytes(
            combined[position:position + 2], "big"
        )
        position += 2

        encrypted_key = combined[position:position + key_length]
        position += key_length

        print(f"Key {index + 1} length:", key_length)

        try:
            candidate_key = rsa_decrypt_key(
                encrypted_key, bob_private
            )

            if recovered_key is None:
                recovered_key = candidate_key

            print(
                f"Key {index + 1} successfully decrypted by Bob."
            )

        except ValueError:
            print(f"Key {index + 1} does not belong to Bob.")

    # Extract the actual AES-GCM ciphertext
    ciphertext = combined[position:]

    print("Nonce length:", len(nonce))
    print("Ciphertext length:", len(ciphertext))

    # Verify the diagnostic decryption
    if recovered_key is not None:

        try:
            diagnostic_result = AESGCM(recovered_key).decrypt(
                nonce,
                ciphertext,
                b"CipherLink:CLG1"
            )

            print(
                "DIAGNOSTIC PASS:",
                diagnostic_result.decode("utf-8")
            )

        except Exception as error:
            print("DIAGNOSTIC FAIL:", repr(error))

    else:
        print("DIAGNOSTIC FAIL: No matching AES key found.")
            # TEST 4: AES-GCM tampering detection
    print("\nTEST 4: AES-GCM tampering detection")

    tampered = bytearray(combined)

    # Modify the last byte of the encrypted message
    tampered[-1] ^= 1

    tampered_ciphertext = bytes(tampered[position:])

    try:
        AESGCM(recovered_key).decrypt(
            nonce,
            tampered_ciphertext,
            b"CipherLink:CLG1"
        )

        print("FAIL: Tampered message was accepted.")

    except Exception:
        print("PASS: AES-GCM detected message tampering.")

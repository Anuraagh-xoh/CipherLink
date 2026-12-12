
import sqlite3

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes

# Connect to database
conn = sqlite3.connect("instance/secure_chat.db")
cursor = conn.cursor()

cursor.execute(
    "SELECT public_key, private_key FROM user WHERE username = ?",
    ("admin",)
)

public_pem, private_pem = cursor.fetchone()

# Load RSA keys
public_key = serialization.load_pem_public_key(
    public_pem.encode()
)

private_key = serialization.load_pem_private_key(
    private_pem.encode(),
    password=None
)

# Original message
message = b"Hello, this is a secure CipherLink message!"

# Encrypt using public key
encrypted_message = public_key.encrypt(
    message,
    padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None
    )
)

print("Encrypted message:", encrypted_message.hex())

# Decrypt using private key
decrypted_message = private_key.decrypt(
    encrypted_message,
    padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None
    )
)

print("Decrypted message:", decrypted_message.decode())

conn.close()

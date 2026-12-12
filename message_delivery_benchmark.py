# message_delivery_benchmark.py

import time

from app import create_app, db
from app.auth.utils import (decrypt_message, encrypt_message, sign_data,
                            verify_signature)
from app.models import User

app = create_app()


def run_delivery_benchmark():
    with app.app_context():
        # Load a user for testing
        user = User.query.filter_by(email="testuser001@cipherlink.test").first()
        if not user:
            print("❌ User not found. Please ensure 'testuser001@cipherlink.test' exists.")
            return

        public_key = user.get_public_key()
        private_key = user.get_private_key()

        message = "This is a secure delivery test message." * 100  # ~3KB

        print("\n📦 Message Delivery Benchmark - Detailed Log\n")

        # Start the full end-to-end timer
        full_start = time.time()

        # Step 1: Encrypt the message
        print("🔐 Step 1: Encrypting message...")
        enc_start = time.time()
        encrypted_message = encrypt_message(message, public_key)
        enc_time = time.time() - enc_start
        print(f"✅ Message encrypted in {enc_time:.4f} seconds.\n")

        # Step 2: Sign the original message
        print("✍️  Step 2: Signing message...")
        sign_start = time.time()
        signature = sign_data(message, private_key)
        sign_time = time.time() - sign_start
        print(f"✅ Message signed in {sign_time:.4f} seconds.\n")

        # Step 3: Simulate message delivery/network latency
        print("📡 Step 3: Simulating network delay (5ms)...")
        time.sleep(0.005)
        print("✅ Network delay simulated.\n")

        # Step 4: Decrypt the message
        print("🔓 Step 4: Decrypting message...")
        dec_start = time.time()
        decrypted_message = decrypt_message(encrypted_message, private_key)
        dec_time = time.time() - dec_start
        print(f"✅ Message decrypted in {dec_time:.4f} seconds.\n")

        # Step 5: Verify the signature
        print("🔍 Step 5: Verifying signature...")
        verify_start = time.time()
        is_valid = verify_signature(decrypted_message, signature, public_key)
        verify_time = time.time() - verify_start
        print(
            f"✅ Signature verification {'passed' if is_valid else 'failed'} in {verify_time:.4f} seconds.\n")

        # Final Benchmark Summary
        full_time = time.time() - full_start
        print("📊 Benchmark Summary:")
        print(f"  🔐 Encryption Time   : {enc_time:.4f} s")
        print(f"  ✍️  Signing Time      : {sign_time:.4f} s")
        print(f"  🔓 Decryption Time   : {dec_time:.4f} s")
        print(f"  🔍 Verification Time : {verify_time:.4f} s")
        print(f"  ⏱️  Total End-to-End  : {full_time:.4f} s")
        print(f"  ✅ Signature Valid    : {is_valid}\n")


if __name__ == "__main__":
    run_delivery_benchmark()


import time
from statistics import mean, median, stdev

from app import create_app
from app.auth.utils import (
    encrypt_message,
    decrypt_message,
    sign_data,
    verify_signature
)
from app.models import User

app = create_app()


def run_throughput_benchmark():
    with app.app_context():

        user = User.query.filter_by(
            email="testuser001@cipherlink.test"
        ).first()

        if not user:
            print("Test user not found.")
            return

        public_key = user.get_public_key()
        private_key = user.get_private_key()

        messages = {
            "Small (512 bytes)": "A" * 512,
            "Medium (10 KB)": "B" * 10_000,
            "Large (1 MB)": "C" * 1_000_000
        }

        iterations = 30

        print("\nSTATISTICAL ANALYSIS OF SECURE COMMUNICATION THROUGHPUT")
        print(f"Iterations per message size: {iterations}\n")

        for label, message in messages.items():

            message_bytes = len(message.encode("utf-8"))
            throughput_results = []
            message_rates = []

            # Warm-up run
            encrypted = encrypt_message(message, public_key)
            signature = sign_data(message, private_key)
            decrypted = decrypt_message(encrypted, private_key)
            verify_signature(decrypted, signature, public_key)

            for _ in range(iterations):

                start = time.perf_counter()

                encrypted = encrypt_message(message, public_key)
                signature = sign_data(message, private_key)

                decrypted = decrypt_message(encrypted, private_key)
                valid = verify_signature(
                    decrypted, signature, public_key
                )

                elapsed = time.perf_counter() - start

                if decrypted != message or not valid:
                    raise ValueError("Security validation failed.")

                mb_per_second = (
                    message_bytes / (1024 * 1024)
                ) / elapsed

                messages_per_second = 1 / elapsed

                throughput_results.append(mb_per_second)
                message_rates.append(messages_per_second)

            print(f"{label}")
            print(f"  Average throughput: {mean(throughput_results):.3f} MB/s")
            print(f"  Median throughput:  {median(throughput_results):.3f} MB/s")
            print(f"  Minimum throughput: {min(throughput_results):.3f} MB/s")
            print(f"  Maximum throughput: {max(throughput_results):.3f} MB/s")
            print(f"  Std deviation:      {stdev(throughput_results):.3f} MB/s")
            print(f"  Messages per second: {mean(message_rates):.2f}")
            print("  Signature valid and message matched: True\n")

        print("All benchmark tests completed successfully.")


if __name__ == "__main__":
    run_throughput_benchmark()

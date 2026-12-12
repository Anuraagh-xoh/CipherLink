import time
from statistics import mean

from app import create_app
from app.auth.utils import encrypt_message, decrypt_message
from app.models import User

app = create_app()


def run_benchmark():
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

        print("\nMESSAGE ENCRYPTION/DECRYPTION PERFORMANCE")
        print(f"Iterations per message size: {iterations}\n")

        for label, message in messages.items():

            encryption_times = []
            decryption_times = []

            for _ in range(iterations):

                start = time.perf_counter()
                encrypted = encrypt_message(message, public_key)
                encryption_times.append(
                    time.perf_counter() - start
                )

                start = time.perf_counter()
                decrypted = decrypt_message(encrypted, private_key)
                decryption_times.append(
                    time.perf_counter() - start
                )

                if decrypted != message:
                    raise ValueError("Decryption result does not match!")

            avg_encrypt = mean(encryption_times) * 1000
            avg_decrypt = mean(decryption_times) * 1000

            print(f"{label}")
            print(f"  Average encryption: {avg_encrypt:.3f} ms")
            print(f"  Average decryption: {avg_decrypt:.3f} ms")
            print("  All messages matched: True\n")


if __name__ == "__main__":
    run_benchmark()
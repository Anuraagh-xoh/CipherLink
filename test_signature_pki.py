import os
import sys
import tempfile
from pathlib import Path

from app import create_app
from app.models import User
from app.pki import validate_user_certificate
from app.auth.utils import sign_data, verify_signature
from app.chat.utils import generate_file_signature, verify_uploaded_file


app = create_app()

passed = 0
failed = 0


def check(name, result):
    global passed, failed

    if result:
        print(f"[PASS] {name}")
        passed += 1
    else:
        print(f"[FAIL] {name}")
        failed += 1


with app.app_context():

    print("\n========== CIPHERLINK PKI SIGNATURE TEST ==========\n")

    # Use existing Anurag account.
    user = User.query.get(18)

    if not user:
        print("[ERROR] User ID 18 not found.")
        sys.exit(1)

    # 1. Validate the user's certificate.
    public_key = validate_user_certificate(user)

    check(
        "User certificate validation",
        public_key is not None
    )

    if public_key is None:
        print("\nCannot continue without a valid certificate.")
        sys.exit(1)

    # Load the corresponding private key.
    private_key = user.get_private_key()

    # 2. Test message signature generation.
    message = "CipherLink PKI message signature test"

    message_signature = sign_data(
        message,
        private_key
    )

    check(
        "Message signature generation",
        bool(message_signature)
    )

    # 3. Test valid message signature.
    valid_message = verify_signature(
        message,
        message_signature,
        public_key
    )

    check(
        "Valid message signature verification",
        valid_message
    )

    # 4. Test tampered message rejection.
    tampered_message = verify_signature(
        message + " MODIFIED",
        message_signature,
        public_key
    )

    check(
        "Tampered message rejection",
        not tampered_message
    )

    # 5. Prepare an isolated temporary upload directory.
    upload_root = Path(
        app.config["UPLOAD_FOLDER"]
    ).resolve()

    upload_root.mkdir(
        parents=True,
        exist_ok=True
    )

    with tempfile.TemporaryDirectory(
        prefix="pki_test_",
        dir=str(upload_root)
    ) as temp_dir:

        test_file = Path(temp_dir) / "pki_test.txt"

        original_content = (
            b"CipherLink temporary PKI file signature test."
        )

        test_file.write_bytes(original_content)

        relative_path = os.path.relpath(
            test_file,
            upload_root
        ).replace("\\", "/")

        # 6. Generate file signature.
        file_signature = generate_file_signature(
            relative_path,
            private_key
        )

        check(
            "File signature generation",
            bool(file_signature)
        )

        # 7. Verify original file.
        valid_file = verify_uploaded_file(
            relative_path,
            file_signature,
            public_key
        )

        check(
            "Valid file signature verification",
            valid_file
        )

        # 8. Modify file contents.
        test_file.write_bytes(
            original_content + b" TAMPERED"
        )

        # 9. Verify modified file is rejected.
        tampered_file = verify_uploaded_file(
            relative_path,
            file_signature,
            public_key
        )

        check(
            "Tampered file rejection",
            not tampered_file
        )

    print("\n==================== SUMMARY ====================")
    print(f"Passed: {passed}")
    print(f"Failed: {failed}")
    print(f"Total:  {passed + failed}")

    if failed == 0:
        print("\n[SUCCESS] All PKI signature tests passed.")
    else:
        print("\n[WARNING] Some PKI signature tests failed.")
        sys.exit(1)

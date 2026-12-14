
from app import create_app
from app.extensions import db
from app.models import User
from app.pki import validate_user_certificate

app = create_app()

with app.app_context():
    users = User.query.order_by(User.id).all()

    passed = 0
    failed = 0

    print("\n========== CIPHERLINK PKI CERTIFICATE TEST ==========\n")

    for user in users:
        public_key = validate_user_certificate(user)

        if public_key is not None:
            passed += 1
            print(f"[PASS] {user.username} (ID: {user.id})")
        else:
            failed += 1
            print(f"[FAIL] {user.username} (ID: {user.id})")

    print("\n==================== SUMMARY ====================")
    print(f"Total users: {len(users)}")
    print(f"Passed:      {passed}")
    print(f"Failed:      {failed}")

    if failed == 0:
        print("\n[SUCCESS] All user certificates passed validation.")
    else:
        print("\n[WARNING] Some certificates failed validation.")

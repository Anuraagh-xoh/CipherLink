from flask import current_app
from werkzeug.utils import secure_filename
import os
from PIL import Image
from app.auth.utils import sign_file, verify_file_signature

ALLOWED_EXTENSIONS = {'png', 'jpg', 'jpeg', 'gif', 'pdf', 'doc', 'docx', 'txt'}


def allowed_file(filename):
    current_app.logger.debug(f"Checking if file {filename} is allowed")
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS


def verify_file_extension(file_stream):
    current_app.logger.debug("Verifying file extension by header")
    try:
        header = file_stream.read(512)  # read more to help with detection
        file_stream.seek(0)

        if header.startswith(b'\xFF\xD8'):
            return 'jpg'
        elif header.startswith(b'\x89PNG\r\n\x1a\n'):
            return 'png'
        elif header.startswith(b'GIF87a') or header.startswith(b'GIF89a'):
            return 'gif'
        elif header.startswith(b'%PDF-'):
            return 'pdf'

        # For text and docx, rely on file extension since headers are not reliable
        return None
    except Exception as e:
        current_app.logger.error(
            f"File extension verification error: {str(e)}")
        return None


def save_file(file, user_id):
    current_app.logger.debug(
        f"Attempting to save file: {file.filename if file else 'None'}, user_id: {user_id}")
    if not file or not allowed_file(file.filename):
        current_app.logger.error(
            f"File {file.filename if file else 'None'} not allowed: extension not in {ALLOWED_EXTENSIONS}")
        return None, None

    # Ensure filename is secure
    filename = secure_filename(file.filename)
    ext = filename.rsplit('.', 1)[1].lower()

    # Extension validation (based on content only for images/pdf)
    header_ext = verify_file_extension(file)
    if header_ext:
        if header_ext != ext and header_ext in {'png', 'jpg', 'jpeg', 'gif', 'pdf'}:
            current_app.logger.error(
                f"Mismatch between file extension and detected type for {file.filename}")
            return None, None

    upload_dir = os.path.join(
        current_app.config['UPLOAD_FOLDER'], str(user_id))
    os.makedirs(upload_dir, exist_ok=True)
    file_path = os.path.join(upload_dir, filename)
    relative_path = os.path.join(str(user_id), filename)

    try:
        # Save images with resizing
        if ext in {'png', 'jpg', 'jpeg', 'gif'}:
            img = Image.open(file)
            img.thumbnail((800, 800))
            img.save(file_path)
            current_app.logger.info(f"Image saved: {file_path}")
        else:
            file.seek(0)  # Ensure pointer reset before saving non-image files
            with open(file_path, 'wb') as f:
                f.write(file.read())
            current_app.logger.info(f"File saved: {file_path}")

        if not os.path.exists(file_path):
            current_app.logger.error(
                f"File {file_path} was not saved correctly")
            return None, None
        if not os.access(file_path, os.R_OK):
            current_app.logger.error(f"File {file_path} is not readable")
            return None, None

        current_app.logger.debug(f"File saved successfully: {relative_path}")
        return filename, relative_path.replace('\\', '/')

    except Exception as e:
        current_app.logger.error(
            f"File save error for {file.filename}: {str(e)}")
        return None, None


def _get_safe_upload_path(file_path):
    """Resolve a file path while preventing access outside UPLOAD_FOLDER."""
    if not isinstance(file_path, str) or not file_path.strip():
        return None

    upload_root = os.path.realpath(
        current_app.config['UPLOAD_FOLDER']
    )
    full_path = os.path.realpath(
        os.path.join(upload_root, file_path)
    )

    try:
        if os.path.commonpath([upload_root, full_path]) != upload_root:
            current_app.logger.warning(
                "Rejected file path outside upload directory"
            )
            return None
    except ValueError:
        return None

    return full_path


def generate_file_signature(file_path, private_key):
    """Generate an RSA-PSS digital signature for an uploaded file."""

    current_app.logger.info(
        "[FILE SIGNATURE] Starting RSA-PSS signature generation"
    )

    full_path = _get_safe_upload_path(file_path)

    if not full_path or not os.path.isfile(full_path):
        current_app.logger.warning(
            "[FILE SIGNATURE] File path invalid or file not found"
        )
        return None

    try:
        with open(full_path, 'rb') as file:
            file_data = file.read()

        current_app.logger.info(
            "[FILE SIGNATURE] Signing file using RSA-PSS with SHA-256"
        )

        signature = sign_file(file_data, private_key)

        if not signature:
            current_app.logger.error(
                "[FILE SIGNATURE] Signature generation returned empty result"
            )
            return None

        current_app.logger.info(
            "[SUCCESS] Digital signature generated successfully for %s",
            os.path.basename(full_path)
        )

        return signature

    except Exception:
        current_app.logger.exception(
            "[ERROR] File signature generation failed"
        )
        return None


def verify_uploaded_file(file_path, signature, public_key):
    """Verify an uploaded file using the sender's RSA public key."""

    current_app.logger.info(
        "[FILE AUDIT] Starting uploaded-file integrity verification"
    )

    if not signature or not public_key:
        current_app.logger.warning(
            "[WARNING] Missing file signature or sender public key"
        )
        return False

    full_path = _get_safe_upload_path(file_path)

    if not full_path or not os.path.isfile(full_path):
        current_app.logger.warning(
            "[WARNING] File path invalid or uploaded file not found"
        )
        return False

    try:
        with open(full_path, 'rb') as file:
            file_data = file.read()

        current_app.logger.info(
            "[FILE AUDIT] Sender public key retrieved"
        )
        current_app.logger.info(
            "[FILE AUDIT] Verifying RSA-PSS signature with SHA-256"
        )

        verified = verify_file_signature(
            file_data,
            signature,
            public_key
        )

        if verified:
            current_app.logger.info(
                "[SUCCESS] File digital signature verified successfully"
            )
            current_app.logger.info(
                "[SUCCESS] File integrity check passed"
            )
        else:
            current_app.logger.warning(
                "[WARNING] File digital signature verification failed"
            )
            current_app.logger.warning(
                "[WARNING] File integrity check failed"
            )

        return bool(verified)

    except Exception:
        current_app.logger.exception(
            "[ERROR] File signature verification encountered an error"
        )
        return False

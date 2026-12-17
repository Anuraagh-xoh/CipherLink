import bleach
import mimetypes
import os
from datetime import datetime, timezone

import google.generativeai as genai

from flask import (
    Blueprint, abort, current_app, flash, jsonify, redirect,
    render_template, request, send_file, url_for
)
from flask_login import current_user, login_required

from app import csrf, db
from app.auth.utils import (
    decrypt_message,
    encrypt_message,
    sign_data,
    verify_signature
)
from app.chat.forms import MessageForm
from app.chat.utils import (
    allowed_file,
    generate_file_signature,
    save_file,
    verify_uploaded_file
)
from app.models import ChatRequest, Message, User
from app.pki import validate_user_certificate

chat_bp = Blueprint('chat', __name__)


# ---------------------------------------------------------
# HELPER FUNCTIONS
# ---------------------------------------------------------

def has_accepted_chat(user_id):
    """Check whether two users have an accepted chat request."""

    return ChatRequest.query.filter(
        (
            (ChatRequest.sender_id == current_user.id) &
            (ChatRequest.recipient_id == user_id)
        ) |
        (
            (ChatRequest.sender_id == user_id) &
            (ChatRequest.recipient_id == current_user.id)
        ),
        ChatRequest.status == 'accepted'
    ).first() is not None


def user_can_access_message(message):
    """Check whether the logged-in user belongs to this message."""

    return current_user.id in (
        message.sender_id,
        message.recipient_id
    )

def get_safe_file_path(message):
    """Resolve a message file path safely inside the upload directory."""

    if not message.file_path:
        return None

    upload_folder = os.path.realpath(
        current_app.config['UPLOAD_FOLDER']
    )

    relative_path = os.path.normpath(
        message.file_path.replace('\\', '/')
    )

    # Reject absolute paths and directory traversal.
    if os.path.isabs(relative_path) or relative_path.startswith('..'):
        current_app.logger.warning(
            f"Rejected unsafe file path for message {message.id}"
        )
        return None

    full_path = os.path.realpath(
        os.path.join(upload_folder, relative_path)
    )

    # Ensure the resolved path remains inside the upload directory.
    if os.path.commonpath([upload_folder, full_path]) != upload_folder:
        current_app.logger.warning(
            f"File path escaped upload directory for message {message.id}"
        )
        return None

    if not os.path.isfile(full_path):
        return None

    return full_path

def verify_message_file_signature(message):
    """Verify a file using the sender's certificate-validated public key."""

    if not message.file_signature:
        current_app.logger.warning(
            "Missing file signature for message %s", message.id
        )
        return False

    sender = User.query.get(message.sender_id)

    if not sender:
        current_app.logger.warning(
            "Sender not found for file message %s", message.id
        )
        return False

    try:
        public_key = validate_user_certificate(sender)

        if not public_key:
            current_app.logger.warning(
                "Sender certificate validation failed for message %s",
                message.id
            )
            return False

        return verify_uploaded_file(
            message.file_path,
            message.file_signature,
            public_key
        )

    except Exception:
        current_app.logger.exception(
            "File signature verification error for message %s",
            message.id
        )
        return False


def process_message_for_display(msg):
    """
    Decrypt a message for the logged-in user and verify
    its signature using the sender's certificate-validated
    public key.

    Supports older outgoing messages stored as plaintext.
    """

    decrypted_body = ''
    signature_valid = False

    sender = User.query.get(msg.sender_id)

    if not sender:
        current_app.logger.error(
            "Sender not found for message ID %s",
            msg.id
        )
        return '[Sender unavailable]', False

    try:
        # Decrypt the message.
        if msg.encrypted_body:
            decrypted_body = decrypt_message(
                msg.encrypted_body,
                current_user.get_private_key()
            )

        elif msg.body:
            decrypted_body = msg.body

        else:
            decrypted_body = ''

        # Validate the sender's certificate.
        public_key = validate_user_certificate(sender)

        if public_key is None:
            current_app.logger.warning(
                "Certificate validation failed for sender of message %s",
                msg.id
            )
            signature_valid = False

        elif msg.signature:
            # Verify using the certificate's public key.
            signature_valid = verify_signature(
                decrypted_body,
                msg.signature,
                public_key
            )

        else:
            # Empty file-only messages may not have text signatures.
            signature_valid = not decrypted_body

    except Exception as e:
        # Preserve compatibility with older outgoing messages.
        if msg.sender_id == current_user.id and msg.body:
            decrypted_body = msg.body

            try:
                public_key = validate_user_certificate(sender)

                signature_valid = (
                    verify_signature(
                        decrypted_body,
                        msg.signature,
                        public_key
                    )
                    if msg.signature and public_key
                    else False
                )

            except Exception:
                current_app.logger.exception(
                    "Legacy signature verification failed for message %s",
                    msg.id
                )
                signature_valid = False

            current_app.logger.warning(
                "Using legacy plaintext for message ID %s",
                msg.id
            )

        else:
            current_app.logger.exception(
                "Message processing error for ID %s",
                msg.id
            )
            decrypted_body = '[Error decrypting message]'
            signature_valid = False

    return decrypted_body, signature_valid


def get_chat_messages(user_id):
    """Retrieve messages exchanged between the logged-in user and another user."""

    return Message.query.filter(
        (
            (Message.sender_id == current_user.id) &
            (Message.recipient_id == user_id)
        ) |
        (
            (Message.sender_id == user_id) &
            (Message.recipient_id == current_user.id)
        )
    ).order_by(Message.timestamp.asc()).all()



# CHAT INDEX
# ---------------------------------------------------------

@chat_bp.route('/index')
@login_required
def index():

    users = User.query.filter(
        User.id != current_user.id
    ).all()

    return render_template(
        'chat/index.html',
        title='Home',
        users=users
    )


# ---------------------------------------------------------
# CHAT PAGE AND SEND MESSAGE
# ---------------------------------------------------------

@chat_bp.route('/chat/<int:user_id>', methods=['GET', 'POST'])
@login_required
def chat(user_id):

    recipient = User.query.get_or_404(user_id)

    if recipient.id == current_user.id:
        abort(403)

    # Validate sender and recipient certificates before processing.
    sender_public_key = validate_user_certificate(current_user)
    recipient_public_key = validate_user_certificate(recipient)

    if sender_public_key is None or recipient_public_key is None:
        current_app.logger.warning(
            "Message rejected because sender or recipient certificate is invalid."
        )
        flash(
            'Messaging is unavailable because a user certificate is invalid.',
            'error'
        )
        return redirect(url_for('chat.index'))

    if not has_accepted_chat(user_id):
        flash(
            'You need to have an accepted chat request before messaging this user.',
            'error'
        )
        return redirect(url_for('chat.index'))

    form = MessageForm()

    if request.method == 'POST':

        if form.validate_on_submit():

            if not form.message.data and not form.file_data.data:
                flash(
                    'Please enter a message or select a file.',
                    'error'
                )
                return redirect(
                    url_for('chat.chat', user_id=user_id)
                )

            file_path = None
            file_signature = None
            filename = None

            # -------------------------------------------------
            # FILE UPLOAD
            # -------------------------------------------------

            if form.file_data.data:

                uploaded_file = form.file_data.data

                if not allowed_file(uploaded_file.filename):
                    flash(
                        'File type not allowed. Allowed types are: '
                        'png, jpg, jpeg, gif, pdf, doc, docx, txt',
                        'warning'
                    )

                    return redirect(
                        url_for('chat.chat', user_id=user_id)
                    )

                filename, file_path = save_file(
                    uploaded_file,
                    current_user.id
                )

                if not filename or not file_path:
                    flash(
                        'Failed to save the file. Please try again.',
                        'error'
                    )

                    return redirect(
                        url_for('chat.chat', user_id=user_id)
                    )

                # Sign the uploaded file using sender's private key.
                file_signature = generate_file_signature(
                    file_path,
                    current_user.get_private_key()
                )

                if not file_signature:
                    flash(
                        'Failed to generate file signature.',
                        'error'
                    )

                    return redirect(
                        url_for('chat.chat', user_id=user_id)
                    )

            # -------------------------------------------------
            # MESSAGE SANITIZATION
            # -------------------------------------------------

            raw_msg = form.message.data or ''

            message_body = bleach.clean(
                raw_msg,
                tags=[],
                attributes={},
                strip=True
            )

            # -------------------------------------------------
            # HYBRID ENCRYPTION
            # -------------------------------------------------

            encrypted_message = ''
            signature = ''

            if message_body:

                # Encrypt AES key for BOTH sender and recipient.
                encrypted_message = encrypt_message(
                    message_body,
                    recipient_public_key,
                    sender_public_key
                )

                # Sign original plaintext using sender's private key.
                signature = sign_data(
                    message_body,
                    current_user.get_private_key()
                )

            # -------------------------------------------------
            # SAVE MESSAGE
            # -------------------------------------------------

            message = Message(
                sender_id=current_user.id,
                recipient_id=user_id,

                # Existing database compatibility.
                # This plaintext field should be removed in a
                # separate database migration after reviewing
                # all application dependencies.
                body=message_body,

                encrypted_body=encrypted_message,
                signature=signature,

                is_file=bool(form.file_data.data),
                file_path=file_path,
                file_signature=file_signature
            )

            try:

                db.session.add(message)
                db.session.commit()

                current_app.logger.info(
                    f"Message sent successfully. ID: {message.id}"
                )

                flash(
                    'Your message has been sent!',
                    'success'
                )

            except Exception as e:

                db.session.rollback()

                current_app.logger.error(
                    f"Database commit error: {str(e)}"
                )

                flash(
                    'Failed to send message. Please try again.',
                    'error'
                )

                return redirect(
                    url_for('chat.chat', user_id=user_id)
                )

            return redirect(
                url_for('chat.chat', user_id=user_id)
            )

        else:

            current_app.logger.warning(
                f"Form validation failed: {form.errors}"
            )

            flash(
                'Invalid form submission. Please check your file type or size.',
                'error'
            )

    # -----------------------------------------------------
    # RETRIEVE AND DECRYPT MESSAGES
    # -----------------------------------------------------

    messages = get_chat_messages(user_id)

    decrypted_messages = []

    for msg in messages:

        decrypted_body, signature_valid = process_message_for_display(msg)

        decrypted_messages.append({
            'id': msg.id,
            'sender_id': msg.sender_id,
            'body': decrypted_body,
            'formatted_timestamp': msg.formatted_timestamp,
            'js_timestamp': msg.js_timestamp,
            'is_file': msg.is_file,
            'file_path': msg.file_path,
            'signature_valid': signature_valid,
            'is_current_user': msg.sender_id == current_user.id
        })

    return render_template(
        'chat/chat.html',
        title=f'Chat with {recipient.username}',
        form=form,
        recipient=recipient,
        messages=decrypted_messages,
        users=User.query.filter(
            User.id != current_user.id
        ).all()
    )


# ---------------------------------------------------------
# GET MESSAGES API
# ---------------------------------------------------------

@chat_bp.route('/get_messages/<int:user_id>')
@login_required
def get_messages(user_id):

    recipient = User.query.get_or_404(user_id)

    if recipient.id == current_user.id:
        abort(403)

    if not has_accepted_chat(user_id):
        abort(403)

    messages = get_chat_messages(user_id)

    decrypted_messages = []

    for msg in messages:

        decrypted_body, signature_valid = process_message_for_display(msg)

        file_url = None
        filename = None

        if msg.is_file:

            file_url = url_for(
                'chat.download_file',
                message_id=msg.id
            )

            if msg.file_path:
                filename = os.path.basename(msg.file_path)

        decrypted_messages.append({
            'id': msg.id,
            'sender_id': msg.sender_id,
            'body': decrypted_body,
            'formatted_timestamp': msg.formatted_timestamp,
            'js_timestamp': msg.js_timestamp,
            'is_file': msg.is_file,
            'file_url': file_url,
            'filename': filename,
            'signature_valid': signature_valid,
            'is_current_user': msg.sender_id == current_user.id,
            'download_url': file_url
        })

    current_app.logger.info(
        f"{current_user.username} retrieved "
        f"{len(decrypted_messages)} messages with {recipient.username}"
    )

    return jsonify(decrypted_messages)


# ---------------------------------------------------------
# FILE PREVIEW
# ---------------------------------------------------------

@chat_bp.route('/preview/<int:message_id>')
@login_required
def preview_file(message_id):

    message = Message.query.get_or_404(message_id)

    if not user_can_access_message(message):
        abort(403)

    if not has_accepted_chat(
        message.recipient_id
        if message.sender_id == current_user.id
        else message.sender_id
    ):
        abort(403)

    if not message.is_file:
        flash(
            'No file associated with this message.',
            'error'
        )

        return redirect(url_for('chat.index'))

    file_path = get_safe_file_path(message)

    if not file_path:
        flash(
            'File not found or invalid file path.',
            'error'
        )
        return redirect(url_for('chat.index'))

    # Verify file integrity before allowing download.
    if not verify_message_file_signature(message):
        current_app.logger.warning(
            "Download blocked: file signature invalid for message %s",
            message.id
        )
        flash(
            'File signature verification failed. Download blocked.',
            'error'
        )
        return redirect(url_for('chat.index'))

    mime_type, _ = mimetypes.guess_type(file_path)

    if not mime_type:
        mime_type = 'application/octet-stream'

    return send_file(
        file_path,
        mimetype=mime_type
    )


# ---------------------------------------------------------
# NIKU AI / GEMINI
# ---------------------------------------------------------

@csrf.exempt
@chat_bp.route('/niku-ai', methods=['POST'])
@login_required
def ask_nikugpt():

    try:

        data = request.get_json(silent=True)

        if not data:
            return jsonify({
                'reply': 'Invalid request format'
            }), 400

        user_message = data.get('message')

        if not user_message or not isinstance(user_message, str):
            return jsonify({
                'reply': 'Please provide a valid message'
            }), 400

        api_key = current_app.config.get('GEMINI_API_KEY')

        if not api_key:
            current_app.logger.error(
                'Missing Gemini API key'
            )

            return jsonify({
                'reply': 'AI service is not configured properly'
            }), 500

        genai.configure(api_key=api_key)

        generation_config = {
            'temperature': 0.7,
            'top_p': 1,
            'top_k': 32,
            'max_output_tokens': 2048
        }

        safety_settings = [
            {
                'category': 'HARM_CATEGORY_HARASSMENT',
                'threshold': 'BLOCK_MEDIUM_AND_ABOVE'
            },
            {
                'category': 'HARM_CATEGORY_HATE_SPEECH',
                'threshold': 'BLOCK_MEDIUM_AND_ABOVE'
            },
            {
                'category': 'HARM_CATEGORY_SEXUALLY_EXPLICIT',
                'threshold': 'BLOCK_MEDIUM_AND_ABOVE'
            },
            {
                'category': 'HARM_CATEGORY_DANGEROUS_CONTENT',
                'threshold': 'BLOCK_MEDIUM_AND_ABOVE'
            }
        ]

        model = genai.GenerativeModel(
            model_name='gemini-2.5-flash',
            generation_config=generation_config,
            safety_settings=safety_settings
        )

        app_context = """
        You are the AI assistant for CipherLink, a Flask-based
        secure messaging application.

        The application uses a hybrid encryption design:
        - AES-GCM is used for message encryption.
        - RSA-OAEP is used to protect AES encryption keys.
        - RSA-PSS signatures are used for message authenticity.
        - Messages can be encrypted for both the sender and recipient.
        - File uploads can be digitally signed.
        - Flask-Login is used for authentication.
        - Bcrypt is used for password hashing.
        - CSRF protection is enabled for supported routes.

        Do not claim that the application is fully secure.
        Explain security limitations honestly when asked.
        """

        security_keywords = [
            'app', 'application', 'secure', 'encryption',
            'flask', 'aes', 'rsa', 'signature',
            'key', 'cryptography', 'security',
            'pki', 'authentication', 'https',
            'file', 'decrypt', 'encrypt',
            'bcrypt', 'csrf', 'hsts', 'csp'
        ]

        prompt = user_message

        if any(
            keyword in user_message.lower()
            for keyword in security_keywords
        ):
            prompt = app_context + '\n\nUser question:\n' + user_message

        response = model.generate_content(prompt)

        if not response or not response.text:
            return jsonify({
                'reply': 'I could not generate a response. Please try again.'
            }), 500

        return jsonify({
            'reply': response.text
        })

    except Exception as e:

        current_app.logger.error(
            f'Gemini API error: {str(e)}',
            exc_info=True
        )

        return jsonify({
            'reply': 'AI service is temporarily unavailable. Please try again later.'
        }), 500


# ---------------------------------------------------------
# DOWNLOAD FILE
# ---------------------------------------------------------

@chat_bp.route('/download/<int:message_id>')
@login_required
def download_file(message_id):

    message = Message.query.get_or_404(message_id)

    if not user_can_access_message(message):
        abort(403)

    other_user_id = (
        message.recipient_id
        if message.sender_id == current_user.id
        else message.sender_id
    )

    if not has_accepted_chat(other_user_id):
        abort(403)

    if not message.is_file:
        flash(
            'No file associated with this message.',
            'error'
        )

        return redirect(url_for('chat.index'))

    file_path = get_safe_file_path(message)

    if not file_path:
        flash(
            'File not found or invalid file path.',
            'error'
        )

        return redirect(url_for('chat.index'))



    # -----------------------------------------------------
    # VERIFY FILE DIGITAL SIGNATURE
    # -----------------------------------------------------

    if not verify_message_file_signature(message):
        current_app.logger.warning(
            "Download blocked: file signature invalid for message %s",
            message.id
        )

        flash(
            'File signature verification failed. Download blocked.',
            'error'
        )

        return redirect(url_for('chat.index'))

    # -----------------------------------------------------
    # DOWNLOAD VERIFIED FILE
    # -----------------------------------------------------

    mime_type, _ = mimetypes.guess_type(file_path)

    if not mime_type:
        mime_type = 'application/octet-stream'

    return send_file(
        file_path,
        as_attachment=True,
        download_name=os.path.basename(file_path),
        mimetype=mime_type
    )


# ---------------------------------------------------------
# SEND CHAT REQUEST
# ---------------------------------------------------------

@chat_bp.route('/send_request/<int:recipient_id>', methods=['POST'])
@login_required
def send_request(recipient_id):

    recipient = User.query.get_or_404(recipient_id)

    if recipient.id == current_user.id:
        abort(403)

    existing_request = ChatRequest.query.filter(
        ChatRequest.sender_id == current_user.id,
        ChatRequest.recipient_id == recipient_id
    ).first()

    if existing_request:

        flash(
            'Request already exists.',
            'info'
        )

        return redirect(url_for('chat.index'))

    created_at = datetime.now(timezone.utc)

    created_at_str = created_at.isoformat()

    request_data = (
        f'CHAT_REQUEST:{current_user.id}:'
        f'{recipient_id}:{created_at_str}'
    )

    try:

        signature = sign_data(
            request_data,
            current_user.get_private_key()
        )

    except Exception as e:

        current_app.logger.error(
            f'Failed to sign chat request: {str(e)}'
        )

        flash(
            'Failed to create request.',
            'error'
        )

        return redirect(url_for('chat.index'))

    chat_request = ChatRequest(
        sender_id=current_user.id,
        recipient_id=recipient_id,
        created_at=created_at,
        created_at_str=created_at_str,
        signature=signature,
        status='pending'
    )

    try:

        db.session.add(chat_request)
        db.session.commit()

        flash(
            'Chat request sent!',
            'success'
        )

    except Exception as e:

        db.session.rollback()

        current_app.logger.error(
            f'Database error: {str(e)}'
        )

        flash(
            'Failed to send request.',
            'error'
        )

    return redirect(url_for('chat.index'))


# ---------------------------------------------------------
# ACCEPT OR REJECT CHAT REQUEST
# ---------------------------------------------------------

@chat_bp.route('/respond_request/<int:request_id>', methods=['POST'])
@login_required
def respond_chat_request(request_id):

    chat_request = ChatRequest.query.get_or_404(request_id)

    if current_user.id != chat_request.recipient_id:
        abort(403)

    action = request.form.get('action')

    if action != 'accept':

        chat_request.status = 'rejected'

        try:
            db.session.commit()

            flash(
                'Request rejected.',
                'info'
            )

        except Exception as e:

            db.session.rollback()

            current_app.logger.error(
                f'Failed to reject request: {str(e)}'
            )

            flash(
                'Failed to reject request.',
                'error'
            )

        return redirect(url_for('chat.index'))

    sender = User.query.get(chat_request.sender_id)

    if not sender:
        flash(
            'Sender not found.',
            'error'
        )

        return redirect(url_for('chat.index'))

    original_data = (
        f'CHAT_REQUEST:{chat_request.sender_id}:'
        f'{chat_request.recipient_id}:'
        f'{chat_request.created_at_str}'
    )

    try:

        sender_public_key = validate_user_certificate(sender)

        if sender_public_key is None:
            current_app.logger.warning(
                "Chat request rejected: sender certificate is invalid."
            )
            signature_valid = False
        else:
            signature_valid = verify_signature(
                original_data,
                chat_request.signature,
                sender_public_key
            )

    except Exception as e:

        current_app.logger.error(
            f'Request signature verification error: {str(e)}'
        )

        signature_valid = False

    if not signature_valid:

        flash(
            'Request verification failed.',
            'error'
        )

        return redirect(url_for('chat.index'))

    chat_request.status = 'accepted'

    try:

        db.session.commit()

        flash(
            'Request accepted!',
            'success'
        )

    except Exception as e:

        db.session.rollback()

        current_app.logger.error(
            f'Failed to accept request: {str(e)}'
        )

        flash(
            'Failed to accept request.',
            'error'
        )

    return redirect(url_for('chat.index'))


# ---------------------------------------------------------
# TEST SIGNATURE FUNCTION
# ---------------------------------------------------------

def test_signature(user_id):

    user = User.query.get_or_404(user_id)

    test_data = 'TEST_SIGNATURE_DATA'

    try:

        signature = sign_data(
            test_data,
            user.get_private_key()
        )

        is_valid = verify_signature(
            test_data,
            signature,
            user.get_public_key()
        )

        return jsonify({
            'success': is_valid,
            'public_key': user.public_key,
            'test_data': test_data,
            'signature': signature,
            'verification_result': is_valid
        })

    except Exception as e:

        current_app.logger.error(
            f'Signature test failed: {str(e)}'
        )

        return jsonify({
            'error': str(e)
        }), 500


# ---------------------------------------------------------
# API TEST SIGNATURE
# ---------------------------------------------------------

@chat_bp.route('/api/test_signature', methods=['POST'])
@login_required
def api_test_signature():

    data = request.get_json(silent=True)

    if not data:
        return jsonify({
            'result': 'Invalid JSON data'
        }), 400

    message = data.get('message')
    sender_email = data.get('sender_email')
    signature = data.get('signature')

    if not all([message, sender_email, signature]):
        return jsonify({
            'result': 'Missing required fields'
        }), 400

    sender = User.query.filter_by(
        email=sender_email
    ).first()

    if not sender:
        return jsonify({
            'result': 'Sender not found'
        }), 404

    try:

        public_key = validate_user_certificate(sender)

        if public_key is None:
            return jsonify({
                'verified': False,
                'result': 'Sender certificate is invalid.'
            }), 403

        verified = verify_signature(
            message,
            signature,
            public_key
        )

        return jsonify({
            'verified': verified,
            'expected_sender': sender_email
        })

    except Exception as e:

        current_app.logger.error(
            f'API signature verification error: {str(e)}'
        )

        return jsonify({
            'result': 'Signature verification error'
        }), 500

# ---------------------------------------------------------
# ADMIN: REVOKE USER CERTIFICATE
# ---------------------------------------------------------

@chat_bp.route(
    '/admin/revoke_certificate/<int:user_id>',
    methods=['POST']
)
@login_required
def revoke_user_certificate(user_id):

    # Only administrators can revoke certificates.
    if not current_user.is_admin:
        current_app.logger.warning(
            "Unauthorized certificate revocation attempt by user %s",
            current_user.id
        )
        abort(403)

    target_user = User.query.get_or_404(user_id)

    # Prevent accidental self-revocation.
    if target_user.id == current_user.id:
        return jsonify({
            'success': False,
            'error': 'You cannot revoke your own certificate.'
        }), 400

    if not target_user.certificate_pem:
        return jsonify({
            'success': False,
            'error': 'The target user has no certificate.'
        }), 400

    if target_user.certificate_revoked:
        return jsonify({
            'success': False,
            'error': 'The certificate is already revoked.'
        }), 409

    try:
        target_user.certificate_revoked = True
        target_user.certificate_revoked_at = datetime.now(timezone.utc)

        db.session.commit()

        current_app.logger.warning(
            "Admin user %s revoked certificate for user %s",
            current_user.id,
            target_user.id
        )

        return jsonify({
            'success': True,
            'message': 'User certificate successfully revoked.',
            'user_id': target_user.id,
            'revoked': True
        }), 200

    except Exception:
        db.session.rollback()

        current_app.logger.exception(
            "Certificate revocation failed for user %s",
            target_user.id
        )

        return jsonify({
            'success': False,
            'error': 'Certificate revocation failed.'
        }), 500

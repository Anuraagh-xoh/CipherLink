# CipherLink

**A Secure Digital Communication and File-Sharing Platform**

CipherLink is a web-based communication platform developed using Python and Flask. It aims to provide registered users with secure messaging and file-sharing capabilities through hybrid cryptography, digital signatures, and Public Key Infrastructure (PKI).

The project explores how modern cryptographic techniques can be integrated into a web application to improve confidentiality, integrity, authentication, and trust.

## Features

- **User Authentication:** Account registration, login, and session management.
- **Secure Messaging:** Hybrid encryption using AES-256-GCM and RSA-OAEP.
- **Digital Signatures:** RSA-PSS signatures for message and file integrity and authenticity verification.
- **Public Key Infrastructure:** X.509 certificates issued through a project Root Certificate Authority.
- **Certificate Validation:** Verification of certificate signatures, validity periods, identities, and public-key correspondence.
- **Certificate Revocation:** Administrator-controlled certificate revocation.
- **File Sharing:** Secure file-sharing functionality using cryptographic protection.
- **Database Integration:** Persistent storage using Flask-SQLAlchemy.

## Technology Stack

| Component | Technology |
|---|---|
| Backend | Python, Flask |
| Database | SQLite, Flask-SQLAlchemy |
| Symmetric Encryption | AES-256-GCM |
| Asymmetric Cryptography | RSA |
| Key Exchange / Encryption | RSA-OAEP |
| Digital Signatures | RSA-PSS |
| Certificate Management | X.509 PKI |
| Cryptographic Library | Python Cryptography |
| Authentication | Flask-Login |
| Password Security | Flask-Bcrypt |

## Cryptographic Architecture

CipherLink uses a hybrid cryptographic approach:

1. AES-256-GCM provides authenticated encryption for message data.
2. RSA-OAEP is used for asymmetric encryption and key protection.
3. RSA-PSS provides digital signatures for integrity and authenticity verification.
4. X.509 certificates establish trust between registered users and the project's Root CA.
5. Certificate validation checks issuer signatures, validity, identity, key usage, and revocation status.

## Project Structure

```text
CipherLink/
├── app/
│   ├── auth/
│   ├── chat/
│   ├── main/
│   ├── models.py
│   └── pki.py
├── certs/
│   ├── cipherlink_ca/
│   └── cipherlink_users/
├── instance/
├── static/
├── config.py
├── requirements.txt
├── run.py
└── README.md
```

## Installation and Setup

### 1. Clone the repository

```bash
git clone https://github.com/Anuraagh-xoh/CipherLink.git
cd CipherLink
```

### 2. Create a virtual environment

Python 3.11 is used for the current development environment.

```bash
python3.11 -m venv venv311
```

### 3. Activate the environment

macOS / Linux:

```bash
source venv311/bin/activate
```

### 4. Install dependencies

```bash
pip install -r requirements.txt
```

### 5. Configure the application

Review `config.py` and configure the required application settings for your environment.

Do not commit production secrets, private keys, passwords, or sensitive configuration files.

### 6. Run the application

```bash
python run.py
```

Open the local application in your browser using the host and port configured by the application.

## Testing

The repository includes tests and utilities covering cryptographic operations and certificate validation.

Examples:

```bash
python test_encryption.py
python test_signature_pki.py
python test_pki_validation.py
```

Run these from the project root with the virtual environment activated.

## Security Considerations

CipherLink is an academic and development project. Its security architecture is evolving.

- Private-key storage and protection require further hardening.
- The current implementation stores sensitive cryptographic material server-side.
- Message plaintext is also retained in the database; therefore, the current architecture should not be described as fully end-to-end encrypted.
- Browser-based authentication-key enrollment and challenge-response authentication are under development.
- Production deployment requires additional security testing, secure secret management, HTTPS configuration, and database hardening.

Never expose the Root CA private key or commit private keys and production credentials to version control.

## Project Status

**Active Development**

CipherLink is being developed as part of an academic cybersecurity project, with ongoing improvements to cryptographic security, PKI integration, authentication, and secure file sharing.

## Author

**Anurag Lamsal**

GitHub: [@Anuraagh-xoh](https://github.com/Anuraagh-xoh)

Repository: [CipherLink](https://github.com/Anuraagh-xoh/CipherLink)

---

*CipherLink — Exploring practical cryptography for secure digital communication.*

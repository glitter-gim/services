# passkey-bridge (minimal)

A minimal WebAuthn (passkey) bridge service that issues a session (JWT cookie) after successful authentication.

## Requirements

- Python 3.10+
- A SQL database (MySQL/PostgreSQL). The example uses SQLAlchemy.
- A browser with passkey support (Chrome/Safari/Edge, etc.)

## Install

```bash
python -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

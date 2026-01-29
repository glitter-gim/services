# WebAuthn Flow Overview

This service implements three flows:

1. Registration (email-known)
2. Authentication (email-known)
3. Authentication (discover)

All flows follow the standard WebAuthn challenge-response model.

State is tracked using a short-lived, HttpOnly cookie and a server-side state table.

No long-term session state is stored by this service.

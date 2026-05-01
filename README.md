# SecureShield - Role-Based Access Control (RBAC) API

**Student:** Ghath Alhalabieh  
**Student Number:** 210208868  
**Project:** Mini Project II - SecureShield  
**Team Name for Video:** SecureShield Team - Ghath Alhalabieh

SecureShield is a Python Flask API that demonstrates secure authentication and role-based authorization using bcrypt password hashing, JWT access tokens, protected routes, token blacklisting, and defensive logging.

## Features Implemented

- Secure user registration with bcrypt hashing and automatic salting.
- Login endpoint that issues signed JWT tokens containing username and role.
- Token validation decorator for protected routes.
- Role-Based Access Control (RBAC):
  - `GET /profile` is accessible by both `user` and `admin`.
  - `DELETE /user/<id>` is accessible only by `admin`.
- Logout endpoint with persistent SQLite token blacklist.
- Defensive logging middleware that writes every `403 Forbidden` attempt to `security.log`.
- Tamper-resistant JWT verification using HMAC SHA-256 signature validation.

## Project Structure

```text
secure_shield_project/
├── app.py                  # Main Flask application and routes
├── config.py               # Application configuration
├── database.py             # SQLite database helpers
├── security.py             # bcrypt, JWT, and route protection logic
├── create_admin.py         # CLI helper for creating an admin account
├── requirements.txt        # Required Python packages
├── demo_requests.http      # Ready-to-run API requests for demo/testing
├── report.md               # Brief project report
├── report.pdf              # PDF version of the report
└── tests/
    └── test_auth_flow.py   # Basic tests for RBAC and logout revocation
```

## Installation

```bash
python -m venv .venv

# Windows
.venv\Scripts\activate

# macOS/Linux
source .venv/bin/activate

pip install -r requirements.txt
```

Optional but recommended:

```bash
# Windows PowerShell
$env:JWT_SECRET="replace-with-a-long-random-secret-key"

# macOS/Linux
export JWT_SECRET="replace-with-a-long-random-secret-key"
```

## Run the Application

```bash
python app.py
```

The API will run at:

```text
http://127.0.0.1:5000
```

## Create an Admin Account

Standard registration always creates a `user` account. This prevents normal users from assigning themselves the `admin` role.

```bash
python create_admin.py admin AdminPass123!
```

## API Endpoints

### 1. Register a Standard User

```bash
curl -X POST http://127.0.0.1:5000/register \
  -H "Content-Type: application/json" \
  -d '{"username":"studentuser","password":"UserPass123!"}'
```

### 2. Login and Receive a JWT

```bash
curl -X POST http://127.0.0.1:5000/login \
  -H "Content-Type: application/json" \
  -d '{"username":"studentuser","password":"UserPass123!"}'
```

Copy the `access_token` from the response.

### 3. Access Profile - Allowed for User and Admin

```bash
curl http://127.0.0.1:5000/profile \
  -H "Authorization: Bearer YOUR_TOKEN_HERE"
```

### 4. Attempt Admin Route as Standard User - Should Return 403

```bash
curl -X DELETE http://127.0.0.1:5000/user/1 \
  -H "Authorization: Bearer USER_TOKEN_HERE"
```

Expected result:

```json
{
  "error": "Forbidden: your role does not have permission to perform this action.",
  "required_roles": ["admin"],
  "your_role": "user"
}
```

This attempt is automatically recorded in `security.log`.

### 5. Logout and Revoke Token

```bash
curl -X POST http://127.0.0.1:5000/logout \
  -H "Authorization: Bearer YOUR_TOKEN_HERE"
```

After logout, the same token is rejected because its `jti` is stored in the SQLite blacklist table.

## Tamper Test Demonstration

1. Login and copy the JWT access token.
2. Paste it into a JWT inspection tool such as jwt.io.
3. Change the payload role from:

```json
"role": "user"
```

To:

```json
"role": "admin"
```

4. Copy the modified token and try to access:

```bash
curl -X DELETE http://127.0.0.1:5000/user/1 \
  -H "Authorization: Bearer TAMPERED_TOKEN_HERE"
```

Expected result:

```json
{
  "error": "Invalid or tampered token. Signature verification failed."
}
```

The server rejects the edited token because the payload was changed without re-signing it using the server's secret key.

## Video Demo Script (2-5 minutes)

Use this flow for the required unlisted YouTube video:

1. Introduce the project: "This is SecureShield, an RBAC API implemented with Flask, bcrypt, JWT, SQLite, and defensive logging."
2. Mention the team name: "SecureShield Team - Ghath Alhalabieh."
3. Show the code structure briefly.
4. Run `python app.py`.
5. Register a normal user.
6. Login as the normal user and show that a JWT token is returned.
7. Use the token to access `/profile` successfully.
8. Use the same normal user token against `DELETE /user/1` and show the `403 Forbidden` response.
9. Open `security.log` and show the logged forbidden attempt.
10. Paste the JWT into jwt.io, change `role` from `user` to `admin`, and use the tampered token against the admin route.
11. Show that the server rejects it because the JWT signature is invalid.
12. Call `/logout`, then try `/profile` again with the same token and show it is revoked.

## Run Tests

```bash
pytest
```

## Security Notes

- Passwords are never stored in plain text.
- New users cannot self-register as admin.
- Admin creation is done through a separate local CLI helper.
- JWT signature verification prevents role tampering.
- Logout is implemented using a persistent token blacklist.
- The server uses database role values as the final authorization source, not user-submitted data.

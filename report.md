# SecureShield: RBAC API Brief Report

**Student:** Ghath Alhalabieh  
**Student Number:** 210208868  
**Project:** Mini Project II - SecureShield  
**Team Name:** SecureShield Team - Ghath Alhalabieh

## 1. Project Overview

SecureShield is a Python Flask backend API that implements secure authentication and role-based access control. The system uses SQLite for local persistence, bcrypt for password hashing, and JSON Web Tokens (JWT) for authenticated requests. The main security goal is to apply the Principle of Least Privilege: a normal user can access only general protected resources, while administrative actions remain restricted to users with the `admin` role.

The implemented API includes user registration, login, protected profile access, an admin-only delete endpoint, logout through JWT blacklisting, and defensive logging of forbidden access attempts. The project separates authentication from authorization: authentication verifies user identity, while authorization checks whether the verified user role is allowed to perform a specific action.

## 2. Authentication and Password Storage

During registration, the API never stores raw passwords. Instead, it uses bcrypt to generate a salted password hash. Bcrypt is suitable for password storage because it is intentionally slow and includes a unique salt for each password. This means that even if two users choose the same password, their stored hashes will be different.

Salting is necessary to prevent Rainbow Table attacks. A Rainbow Table is a precomputed table of common passwords and their hash values. Without a salt, an attacker who steals the password database can compare stored hashes against those precomputed values. With a unique salt, the same password produces a different hash, making generic precomputed tables ineffective and forcing the attacker to attack each password individually.

## 3. JWT Authentication Flow

The `/login` endpoint verifies the username and password. If authentication succeeds, the server creates a signed JWT containing essential identity claims such as the user ID, username, role, issued-at time, expiry time, and a unique token ID (`jti`). Protected endpoints require the token to be sent in the `Authorization` header using the Bearer format.

The server validates every protected request by checking that the token exists, has not expired, has a valid signature, belongs to an existing user, and has not been revoked. If the user manually edits the JWT payload, for example by changing the role from `user` to `admin`, the signature no longer matches and the server rejects the token.

## 4. Role-Based Access Control

SecureShield implements two protected access levels. The `GET /profile` endpoint is available to both `user` and `admin` roles. The `DELETE /user/<id>` endpoint is restricted to the `admin` role only. A standard user attempting to access the admin route receives a `403 Forbidden` response.

This design follows least privilege because normal accounts are not allowed to perform administrative deletion. Also, the public registration endpoint always creates a standard `user` account. Admin accounts are created through a separate local CLI helper, which prevents users from registering themselves as administrators.

## 5. Token Revocation and Defensive Logging

JWTs are normally stateless, so logout requires an explicit revocation strategy. SecureShield implements logout by storing the token's unique `jti` value in a SQLite blacklist table. After logout, the same token is rejected even if it has not yet reached its natural expiry time.

The application also includes a defensive logging middleware. Every `403 Forbidden` response is written to `security.log` with the timestamp, username, role, requested action, IP address, and endpoint. This creates an audit trail for suspicious authorization attempts.

## 6. Risks of Storing Sensitive Data in JWT Payloads

A JWT payload should not contain sensitive information such as passwords, password hashes, credit card numbers, private keys, or secret personal data. JWT payloads are Base64URL encoded, not encrypted. Anyone who obtains the token can decode and read its payload even if they cannot modify it successfully.

For this reason, SecureShield stores only minimal identity and authorization claims in the token. Passwords are never placed inside the JWT. The server also re-checks the user from the database during protected requests, so the database remains the authoritative source for the user's role and account existence.

## 7. Conclusion

SecureShield demonstrates a secure backend authentication and authorization model using bcrypt, JWT, role checks, revocation, and logging. The implementation prevents plain-text password storage, rejects tampered tokens, blocks standard users from admin-only routes, and records forbidden access attempts for security review.

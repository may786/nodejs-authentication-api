# AuthVault — Node authentication API

Original local authentication service using Node HTTP, SQLite, password hashing with salted scrypt, opaque 256-bit session tokens stored as SHA-256 hashes, expiry, logout and bounded IP-based rate limiting. No external dependencies.

## Run
Node.js 22.13+.
```sh
npm start
npm test
```
Server listens on 127.0.0.1:3002. Use disposable demo credentials only. API documentation:
| Method | Endpoint | Input |
| --- | --- | --- |
| GET | /health | none |
| POST | /register | email, password |
| POST | /login | email, password |
| GET | /me | Authorization: Bearer token |
| POST | /logout | Authorization: Bearer token |

Registration returns an id and normalized email. Login returns a session token and expiry. The protected endpoint returns id/email, and logout revokes the session. Responses use 401, 409, 422 and 429 where appropriate. Do not commit database files or real tokens.

## Security scope
Local educational demonstration, not production identity infrastructure. A production service needs TLS, secure client session storage, distributed rate limiting, email ownership verification, account recovery, MFA, operational monitoring and security review. Registration reveals whether an email is already present; use an enumeration-resistant recovery/registration design for public deployment. Five automated tests cover storage, expiry, revocation, abuse-control behavior and HTTP flow.

AI-assisted original portfolio starter.

## Continuous integration

[![CI](https://github.com/may786/nodejs-authentication-api/actions/workflows/ci.yml/badge.svg)](https://github.com/may786/nodejs-authentication-api/actions/workflows/ci.yml)

The GitHub Actions workflow is configured for pushes, pull requests and manual runs. To reproduce the automated verification locally after satisfying the setup prerequisites:

```sh
npm test
```

A configured workflow is not evidence that a run succeeded; check the Actions tab for the latest result. This repository is a portfolio demonstration, not a production deployment.

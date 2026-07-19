# Multi-user Auth API

FastAPI + PostgreSQL + Redis. JWT access/refresh tokens, bcrypt hashing, role-based access, email verification, refresh token rotation.

## Endpoints

| Method | Route | Auth | Description |
|--------|-------|------|-------------|
| POST | `/auth/register` | — | Create account |
| GET | `/auth/verify-email?token=` | — | Verify email |
| POST | `/auth/login` | — | Get access + refresh tokens |
| POST | `/auth/refresh` | — | Rotate refresh token |
| POST | `/auth/logout` | — | Revoke refresh token |
| GET | `/users/me` | user | Your profile |
| PATCH | `/users/me` | verified | Update username/password |
| GET | `/users` | admin | List all users |
| PATCH | `/users/{id}/role` | admin | Change user role |

## Auth flow

```
Register → get verify_token → GET /auth/verify-email?token=...
→ POST /auth/login → { access_token, refresh_token }
→ use access_token in header: Authorization: Bearer <token>
→ when access expires → POST /auth/refresh → new token pair
→ POST /auth/logout → refresh token revoked in Redis
```

## Quick test (curl)

```bash
# register
curl -X POST http://localhost:8000/auth/register \
  -H "Content-Type: application/json" \
  -d '{"email":"dev@test.com","username":"devendra","password":"secret123"}'

# verify (use token from register response)
curl "http://localhost:8000/auth/verify-email?token=<token>"

# login
curl -X POST http://localhost:8000/auth/login \
  -H "Content-Type: application/json" \
  -d '{"email":"dev@test.com","password":"secret123"}'

# get profile (use access_token from login)
curl http://localhost:8000/users/me \
  -H "Authorization: Bearer <access_token>"
```

## Run

```bash
cp .env.example .env          # set a real SECRET_KEY
docker-compose up -d
pip install -r requirements.txt
uvicorn app.main:app --reload
# Swagger UI → http://localhost:8000/docs
```

## Security notes
- Access tokens expire in 15 min (configurable)
- Refresh tokens stored as JTI in Redis — revoked on logout
- Refresh tokens rotate on every use — stolen token can't be reused
- Passwords hashed with bcrypt (cost factor 12 by default)
- Email verification required before profile updates

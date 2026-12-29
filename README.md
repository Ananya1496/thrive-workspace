# Thrive Workspace Backend (KIIT Team Dashboard)

Zero-dependency **Python 3 + SQLite + `scrypt` password hashing** backend serving the updated Thrive Workspace dashboard.

## Run Locally
```bash
cd C:\thrive\workspace-backend
python server.py
```
Open **http://localhost:3000** in your browser.

## Default Accounts
- **Admin / Head of Dashboard:** `amisha@kiit.ac.in` / `thrive123`
- **Members:** `rahul@kiit.ac.in`, `sneha@kiit.ac.in`, `aarav@kiit.ac.in` / `thrive123`
- New members can also self-register with any `@kiit.ac.in` email ID and password.

## Security Note on KIIT Email Passwords
A web app should **never** collect or test a user's real KIIT mail/Google password directly. Instead:
- Every member creates/uses their own **Workspace password** for their `@kiit.ac.in` email ID.
- Passwords are stored strictly as salted **`scrypt`** hashes in `workspace.db` and verified in constant time (`hmac.compare_digest`).
- Wrong passwords return **`401 Wrong password`** with remaining attempts, and lock the account for 15 minutes after 5 failed tries (`429`).
- *(To verify against users' actual KIIT Google/Microsoft accounts without storing passwords, add Google/Microsoft OAuth SSO later.)*

## Key Endpoints
- `POST /api/auth/register` — Register with `@kiit.ac.in` email & password
- `POST /api/auth/login` — Authenticate & verify password (`401 WRONG_PASSWORD` on mismatch)
- `POST /api/auth/logout` — Revoke session token
- `GET /api/dashboard` — Stats, Admin/Head info, Sprint, **Pending Work This Week**, and recent logs
- `GET /api/tasks`, `POST /api/tasks` *(Admin only)*, `PATCH /api/tasks/{id}`, `DELETE /api/tasks/{id}` *(Admin only)*
- `GET /api/logs`, `POST /api/logs` *(automatically stamped with logged-in member's name)*
- `GET /api/members`, `POST /api/members` *(Admin only)*
- `GET /api/records`, `POST /api/records`
- `GET /api/sprint`, `PUT /api/sprint` *(Admin only)*

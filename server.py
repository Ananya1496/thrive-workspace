#!/usr/bin/env python3
"""
Thrive Workspace Backend
Zero-dependency Python 3 server using SQLite + scrypt password hashing + session tokens.
Supports:
  - KIIT email (@kiit.ac.in) + salted scrypt password authentication (with Wrong Password & lockout)
  - Custom member domain tags & titles (anyone whose title contains "head" or "admin" gets Head/Admin permissions)
  - Domain auto-assignment (assign a task to Frontend / Backend / Product Development / custom tag)
  - One-click task checkbox toggle (auto-updates Pending & Pending This Week counts)
  - Live auto-sync (/api/version polling every 2s so changes by the Head appear automatically)

Run: python server.py
Open: http://localhost:3000
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

BASE_DIR = Path(__file__).resolve().parent
PUBLIC_DIR = BASE_DIR / "public"
DB_PATH = BASE_DIR / "workspace.db"
UPLOADS_DIR = BASE_DIR / "uploads"
MAX_PDF_BYTES = 5 * 1024 * 1024  # 5 MB limit for task PDF attachments

ALLOWED_DOMAIN = "@kiit.ac.in"
PORT = int(os.environ.get("PORT", "3000"))
MAX_FAILED_ATTEMPTS = 5
LOCK_MINUTES = 15
SESSION_DAYS = 7

VALID_STATUSES = {"Not Started", "In Progress", "Under Review", "Completed", "Blocked"}
MEMBER_TAG_MAP = {
    "head": "Head",
    "frontend": "Frontend",
    "backend": "Backend",
    "marketing": "Marketing",
    "product development": "Product Development",
}
DEFAULT_DOMAINS = [
    "Frontend",
    "Backend",
    "Marketing",
    "Product Development",
    "Operations",
    "Partnerships",
    "Product & Technology",
]
VALID_RECORD_TYPES = {
    "content", "feedback", "leads", "requests", "plans",
    "venues", "meetings", "features", "bugs", "releases"
}

EMAIL_RE = re.compile(r"^[a-z0-9._%+-]+@kiit\.ac\.in$")

# Live sync version counter (incremented on every DB write)
_version_lock = threading.Lock()
_data_version = 1


def bump_version() -> int:
    global _data_version
    with _version_lock:
        _data_version += 1
        return _data_version


def get_version() -> int:
    with _version_lock:
        return _data_version


def utc_now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def today_iso() -> str:
    return dt.date.today().isoformat()


def current_week_bounds() -> tuple[str, str]:
    today = dt.date.today()
    monday = today - dt.timedelta(days=today.weekday())
    sunday = monday + dt.timedelta(days=6)
    return monday.isoformat(), sunday.isoformat()


def canonical_member_tag(raw: str) -> tuple[str | None, str | None]:
    """Validates and normalizes a member tag. Returns (tag, error)."""
    cleaned = (raw or "").strip()
    if not cleaned:
        return None, "Please select or enter a member tag."
    low = cleaned.lower()
    if low in MEMBER_TAG_MAP:
        return MEMBER_TAG_MAP[low], None
    if re.search(r"\bhead\b", low):
        return None, "Only one Head is allowed for the entire team. Please select 'Head' or use a tag without 'Head'."
    if len(cleaned) > 40:
        return None, "Custom member tag must be 40 characters or fewer."
    return cleaned, None


def infer_role_from_title(title: str, explicit_role: str | None = None) -> str:
    """Only the single team 'Head' gets the ADMIN role."""
    if explicit_role == "ADMIN":
        return "ADMIN"
    low = (title or "").strip().lower()
    if low == "head":
        return "ADMIN"
    return "MEMBER"


def head_exists(conn: sqlite3.Connection, exclude_user_id: int | None = None) -> bool:
    if exclude_user_id is None:
        row = conn.execute("SELECT id FROM users WHERE role = 'ADMIN' LIMIT 1").fetchone()
    else:
        row = conn.execute(
            "SELECT id FROM users WHERE role = 'ADMIN' AND id != ? LIMIT 1",
            (exclude_user_id,),
        ).fetchone()
    return row is not None


def normalize_domain(raw: str) -> str:
    cleaned = (raw or "").strip()
    return cleaned if cleaned else "Product Development"


def hash_password(password: str, salt: bytes | None = None) -> tuple[str, str]:
    if salt is None:
        salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**14, r=8, p=1)
    return dk.hex(), salt.hex()


def verify_password(password: str, stored_hash_hex: str, salt_hex: str) -> bool:
    computed_hex, _ = hash_password(password, bytes.fromhex(salt_hex))
    return hmac.compare_digest(computed_hex, stored_hash_hex)


def get_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db() -> None:
    with get_conn() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                kiit_email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                password_salt TEXT NOT NULL,
                role TEXT NOT NULL CHECK(role IN ('ADMIN', 'MEMBER')) DEFAULT 'MEMBER',
                title TEXT NOT NULL DEFAULT 'Team Member',
                department TEXT NOT NULL DEFAULT 'Product Development',
                failed_attempts INTEGER NOT NULL DEFAULT 0,
                locked_until TEXT,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS sessions (
                token TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL,
                expires_at TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS tasks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                title TEXT NOT NULL,
                area TEXT NOT NULL,
                assignee_id INTEGER,
                assigned_by_id INTEGER NOT NULL,
                due_date TEXT,
                status TEXT NOT NULL DEFAULT 'Not Started',
                remarks TEXT NOT NULL DEFAULT '',
                attachment_name TEXT,
                attachment_path TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                FOREIGN KEY (assignee_id) REFERENCES users(id) ON DELETE SET NULL,
                FOREIGN KEY (assigned_by_id) REFERENCES users(id)
            );

            CREATE TABLE IF NOT EXISTS work_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                work_date TEXT NOT NULL,
                area TEXT NOT NULL,
                hours REAL,
                work TEXT NOT NULL,
                status TEXT NOT NULL,
                remarks TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id)
            );

            CREATE TABLE IF NOT EXISTS records (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                record_type TEXT NOT NULL,
                title TEXT NOT NULL,
                detail TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL DEFAULT 'Not Started',
                created_by_id INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY (created_by_id) REFERENCES users(id)
            );

            CREATE TABLE IF NOT EXISTS sprint (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                name TEXT NOT NULL,
                goal TEXT NOT NULL,
                start_date TEXT NOT NULL,
                end_date TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            """
        )

        UPLOADS_DIR.mkdir(parents=True, exist_ok=True)
        # Safe migration for existing databases created before PDF attachments
        task_cols = {r["name"] for r in conn.execute("PRAGMA table_info(tasks)").fetchall()}
        if "attachment_name" not in task_cols:
            conn.execute("ALTER TABLE tasks ADD COLUMN attachment_name TEXT")
        if "attachment_path" not in task_cols:
            conn.execute("ALTER TABLE tasks ADD COLUMN attachment_path TEXT")
        conn.commit()

        # Ensure a default sprint exists without hardcoding any users or roles
        sp_count = conn.execute("SELECT COUNT(*) FROM sprint").fetchone()[0]
        if sp_count == 0:
            now_iso = utc_now().isoformat()
            mon_str, _ = current_week_bounds()
            conn.execute(
                """
                INSERT INTO sprint (id, name, goal, start_date, end_date, updated_at)
                VALUES (1, ?, ?, ?, ?, ?)
                """,
                (
                    "Sprint 01 — Foundation",
                    "Set up core workflows and product foundations",
                    mon_str,
                    (dt.date.today() + dt.timedelta(days=14)).isoformat(),
                    now_iso,
                ),
            )
            conn.commit()


def public_user(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": row["id"],
        "name": row["name"],
        "kiitEmail": row["kiit_email"],
        "role": row["role"],
        "title": row["title"],
        "department": row["department"],
        "domainTag": row["department"],
        "isAdmin": row["role"] == "ADMIN",
    }


def save_pdf_attachment(raw_name: str, raw_b64: str) -> tuple[str | None, str | None, str | None]:
    """Validates and saves a base64-encoded PDF. Returns (display_name, stored_filename, error)."""
    name = Path((raw_name or "").strip()).name
    if not name or not name.lower().endswith(".pdf"):
        return None, None, "Only PDF (.pdf) files are allowed."
    safe_name = re.sub(r'[^\w.\- ()]', "_", name)[:120]
    b64_part = (raw_b64 or "").strip()
    if "," in b64_part and b64_part.lower().startswith("data:"):
        b64_part = b64_part.split(",", 1)[1]
    try:
        pdf_bytes = base64.b64decode(b64_part, validate=True)
    except Exception:
        return None, None, "Invalid PDF file data."
    if len(pdf_bytes) == 0:
        return None, None, "The uploaded PDF file is empty."
    if len(pdf_bytes) > MAX_PDF_BYTES:
        return None, None, "PDF file must be 5 MB or smaller."
    if not pdf_bytes.startswith(b"%PDF"):
        return None, None, "Uploaded file is not a valid PDF document."
    UPLOADS_DIR.mkdir(parents=True, exist_ok=True)
    stored = f"{secrets.token_hex(12)}.pdf"
    (UPLOADS_DIR / stored).write_bytes(pdf_bytes)
    return safe_name, stored, None


def remove_pdf_file(stored_filename: str | None) -> None:
    if not stored_filename:
        return
    try:
        p = (UPLOADS_DIR / Path(stored_filename).name).resolve()
        if p.parent == UPLOADS_DIR.resolve() and p.is_file():
            p.unlink()
    except Exception:
        pass


def task_dict(row: sqlite3.Row) -> dict[str, Any]:
    assignee_name = row["assignee_name"]
    is_domain_wide = row["assignee_id"] is None
    att_name = row["attachment_name"] if "attachment_name" in row.keys() else None
    att_path = row["attachment_path"] if "attachment_path" in row.keys() else None
    return {
        "id": row["id"],
        "title": row["title"],
        "area": row["area"],
        "assigneeId": row["assignee_id"],
        "owner": assignee_name if assignee_name else f"All {row['area']} Members",
        "isDomainTask": is_domain_wide,
        "assignedById": row["assigned_by_id"],
        "assignedBy": row["assigned_by_name"],
        "due": row["due_date"] or "",
        "status": row["status"],
        "completed": row["status"] == "Completed",
        "remarks": row["remarks"] or "",
        "attachmentName": att_name or "",
        "attachmentUrl": f"/api/tasks/{row['id']}/attachment" if att_path else "",
        "updatedAt": row["updated_at"],
    }


def log_dict(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": row["id"],
        "userId": row["user_id"],
        "member": row["user_name"],
        "title": row["user_title"],
        "department": row["department"],
        "date": row["work_date"],
        "area": row["area"],
        "hours": row["hours"],
        "work": row["work"],
        "status": row["status"],
        "remarks": row["remarks"] or "",
        "createdAt": row["created_at"],
    }


def create_session(conn: sqlite3.Connection, user_id: int) -> str:
    token = secrets.token_urlsafe(32)
    now = utc_now()
    expires = now + dt.timedelta(days=SESSION_DAYS)
    conn.execute(
        "INSERT INTO sessions (token, user_id, expires_at, created_at) VALUES (?, ?, ?, ?)",
        (token, user_id, expires.isoformat(), now.isoformat()),
    )
    return token


def fetch_tasks(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    rows = conn.execute(
        """
        SELECT t.*,
               u.name AS assignee_name,
               a.name AS assigned_by_name
        FROM tasks t
        LEFT JOIN users u ON u.id = t.assignee_id
        JOIN users a ON a.id = t.assigned_by_id
        ORDER BY t.id DESC
        """
    ).fetchall()
    return [task_dict(r) for r in rows]


def task_belongs_to_user(task: dict[str, Any], user_row: sqlite3.Row) -> bool:
    if task["assigneeId"] == user_row["id"]:
        return True
    if task["isDomainTask"] and task["area"].strip().lower() == user_row["department"].strip().lower():
        return True
    return False


def fetch_logs(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    rows = conn.execute(
        """
        SELECT l.*, u.name AS user_name, u.department, u.title AS user_title
        FROM work_logs l
        JOIN users u ON u.id = l.user_id
        ORDER BY l.work_date DESC, l.id DESC
        """
    ).fetchall()
    return [log_dict(r) for r in rows]


def fetch_all_domains(conn: sqlite3.Connection) -> list[str]:
    seen: list[str] = list(DEFAULT_DOMAINS)
    low_seen = {d.lower() for d in seen}
    for row in conn.execute("SELECT DISTINCT department FROM users").fetchall():
        d = (row["department"] or "").strip()
        if d and d.lower() not in low_seen:
            seen.append(d)
            low_seen.add(d.lower())
    for row in conn.execute("SELECT DISTINCT area FROM tasks").fetchall():
        d = (row["area"] or "").strip()
        if d and d.lower() not in low_seen:
            seen.append(d)
            low_seen.add(d.lower())
    return seen


class WorkspaceHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:
        pass

    def send_json(self, code: int, payload: Any) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
        self.end_headers()
        self.wfile.write(body)

    def send_file(self, path: Path, content_type: str) -> None:
        if not path.is_file():
            self.send_json(404, {"error": "Not found"})
            return
        body = path.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def read_json(self) -> dict[str, Any] | None:
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0:
            return {}
        try:
            raw = self.rfile.read(length).decode("utf-8")
            data = json.loads(raw)
            return data if isinstance(data, dict) else None
        except Exception:
            return None

    def get_auth_user(self, conn: sqlite3.Connection, token_override: str | None = None) -> tuple[sqlite3.Row | None, str | None]:
        if token_override:
            token = token_override.strip()
        else:
            auth_header = self.headers.get("Authorization", "")
            if not auth_header.startswith("Bearer "):
                return None, None
            token = auth_header[7:].strip()
        if not token:
            return None, None
        row = conn.execute(
            """
            SELECT u.*, s.expires_at
            FROM sessions s
            JOIN users u ON u.id = s.user_id
            WHERE s.token = ?
            """,
            (token,),
        ).fetchone()
        if not row:
            return None, None
        if dt.datetime.fromisoformat(row["expires_at"]) < utc_now():
            conn.execute("DELETE FROM sessions WHERE token = ?", (token,))
            conn.commit()
            return None, None
        return row, token

    def do_OPTIONS(self) -> None:
        self.send_json(200, {"ok": True})

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)

        if path in ("/", "/index.html"):
            self.send_file(PUBLIC_DIR / "index.html", "text/html; charset=utf-8")
            return

        if path == "/api/health":
            self.send_json(200, {"status": "UP", "service": "thrive-workspace-backend", "version": get_version()})
            return

        if path == "/api/version":
            self.send_json(200, {"version": get_version()})
            return

        if path == "/api/auth/meta":
            with get_conn() as conn:
                self.send_json(200, {
                    "hasHead": head_exists(conn),
                    "memberTags": ["Head", "Frontend", "Backend", "Marketing", "Product Development"],
                })
            return

        with get_conn() as conn:
            token_qs = (qs.get("token", [""])[0] or "").strip() or None
            user, _ = self.get_auth_user(conn, token_override=token_qs)
            if not user:
                self.send_json(401, {"error": "Please sign in with your KIIT email ID."})
                return

            att_match = re.match(r"^/api/tasks/(\d+)/attachment$", path)
            if att_match:
                task_id = int(att_match.group(1))
                row = conn.execute(
                    "SELECT attachment_name, attachment_path FROM tasks WHERE id = ?",
                    (task_id,),
                ).fetchone()
                if not row or not row["attachment_path"]:
                    self.send_json(404, {"error": "No PDF attached to this task."})
                    return
                pdf_path = (UPLOADS_DIR / Path(row["attachment_path"]).name).resolve()
                if pdf_path.parent != UPLOADS_DIR.resolve() or not pdf_path.is_file():
                    self.send_json(404, {"error": "Attached PDF file not found on server."})
                    return
                body = pdf_path.read_bytes()
                disp_name = (row["attachment_name"] or "task.pdf").replace('"', "_")
                self.send_response(200)
                self.send_header("Content-Type", "application/pdf")
                self.send_header("Content-Disposition", f'inline; filename="{disp_name}"')
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(body)
                return

            if path == "/api/auth/me":
                heads = conn.execute("SELECT * FROM users WHERE role = 'ADMIN' ORDER BY id ASC").fetchall()
                self.send_json(200, {
                    "user": public_user(user),
                    "admin": public_user(heads[0]) if heads else None,
                    "heads": [public_user(h) for h in heads],
                    "domains": fetch_all_domains(conn),
                    "version": get_version(),
                })
                return

            if path == "/api/dashboard":
                all_tasks = fetch_tasks(conn)
                all_logs = fetch_logs(conn)
                members_rows = conn.execute(
                    "SELECT * FROM users ORDER BY CASE WHEN role='ADMIN' THEN 0 ELSE 1 END, name ASC"
                ).fetchall()
                heads = [public_user(m) for m in members_rows if m["role"] == "ADMIN"]
                sprint_row = conn.execute("SELECT * FROM sprint WHERE id = 1").fetchone()

                today_s = today_iso()
                week_start, week_end = current_week_bounds()

                my_tasks = [t for t in all_tasks if task_belongs_to_user(t, user)]
                completed = sum(1 for t in all_tasks if t["status"] == "Completed")
                pending = len(all_tasks) - completed
                overdue = sum(1 for t in all_tasks if t["status"] != "Completed" and t["due"] and t["due"] < today_s)
                pending_this_week = [
                    t for t in all_tasks
                    if t["status"] != "Completed" and t["due"] and week_start <= t["due"] <= week_end
                ]
                pending_this_week.sort(key=lambda t: t["due"])

                my_pending = [t for t in my_tasks if t["status"] != "Completed"]
                my_pending.sort(key=lambda t: t["due"] or "9999-12-31")

                self.send_json(200, {
                    "version": get_version(),
                    "stats": {
                        "completed": completed,
                        "pending": pending,
                        "overdue": overdue,
                        "pendingThisWeek": len(pending_this_week),
                        "myPending": len(my_pending),
                        "members": len(members_rows),
                        "logs": len(all_logs),
                    },
                    "weekRange": {"start": week_start, "end": week_end},
                    "admin": heads[0] if heads else None,
                    "heads": heads,
                    "domains": fetch_all_domains(conn),
                    "sprint": {
                        "name": sprint_row["name"],
                        "goal": sprint_row["goal"],
                        "start": sprint_row["start_date"],
                        "end": sprint_row["end_date"],
                    } if sprint_row else None,
                    "myTasks": my_tasks,
                    "pendingThisWeek": pending_this_week,
                    "recentLogs": all_logs[:8],
                })
                return

            if path == "/api/members":
                rows = conn.execute(
                    "SELECT * FROM users ORDER BY CASE WHEN role='ADMIN' THEN 0 ELSE 1 END, name ASC"
                ).fetchall()
                self.send_json(200, [public_user(r) for r in rows])
                return

            if path == "/api/tasks":
                self.send_json(200, fetch_tasks(conn))
                return

            if path == "/api/logs":
                self.send_json(200, fetch_logs(conn))
                return

            if path == "/api/records":
                rtype = (qs.get("type", [""])[0] or "").strip()
                if rtype:
                    rows = conn.execute(
                        "SELECT * FROM records WHERE record_type = ? ORDER BY id DESC", (rtype,)
                    ).fetchall()
                    self.send_json(200, [dict(r) for r in rows])
                else:
                    grouped: dict[str, list[dict[str, Any]]] = {k: [] for k in VALID_RECORD_TYPES}
                    for r in conn.execute("SELECT * FROM records ORDER BY id DESC").fetchall():
                        grouped.setdefault(r["record_type"], []).append(dict(r))
                    self.send_json(200, grouped)
                return

            if path == "/api/sprint":
                row = conn.execute("SELECT * FROM sprint WHERE id = 1").fetchone()
                self.send_json(200, {
                    "name": row["name"],
                    "goal": row["goal"],
                    "start": row["start_date"],
                    "end": row["end_date"],
                } if row else {})
                return

        self.send_json(404, {"error": "Endpoint not found"})

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        data = self.read_json()
        if data is None:
            self.send_json(400, {"error": "Invalid JSON body"})
            return

        with get_conn() as conn:
            if path == "/api/auth/register":
                name = str(data.get("name", "")).strip()
                email = str(data.get("kiitEmail", "")).strip().lower()
                password = str(data.get("password", ""))
                raw_tag = str(data.get("memberTag", data.get("title", data.get("department", "")))).strip()
                member_tag, tag_err = canonical_member_tag(raw_tag)
                if tag_err or not member_tag:
                    self.send_json(400, {"error": tag_err or "Please select or enter a valid member tag."})
                    return
                department = member_tag
                title = member_tag
                role = infer_role_from_title(member_tag)

                if len(name) < 2:
                    self.send_json(400, {"error": "Please enter your full name."})
                    return
                if not EMAIL_RE.match(email):
                    self.send_json(400, {"error": f"Please use a valid KIIT email ID ending in {ALLOWED_DOMAIN}."})
                    return
                if len(password) < 6:
                    self.send_json(400, {"error": "Password must be at least 6 characters long."})
                    return

                existing = conn.execute("SELECT id FROM users WHERE kiit_email = ?", (email,)).fetchone()
                if existing:
                    self.send_json(409, {"error": "An account with this KIIT email already exists. Please sign in."})
                    return

                if role == "ADMIN" and head_exists(conn):
                    self.send_json(409, {"error": "A Head is already assigned for this team. Only one Head is allowed."})
                    return

                pw_hash, pw_salt = hash_password(password)
                now_iso = utc_now().isoformat()
                cur = conn.execute(
                    """
                    INSERT INTO users (name, kiit_email, password_hash, password_salt, role, title, department, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (name, email, pw_hash, pw_salt, role, title, department, now_iso),
                )
                user_id = cur.lastrowid
                token = create_session(conn, user_id)
                conn.commit()
                bump_version()
                user_row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
                self.send_json(201, {"token": token, "user": public_user(user_row)})
                return

            if path == "/api/auth/login":
                email = str(data.get("kiitEmail", "")).strip().lower()
                password = str(data.get("password", ""))

                if not EMAIL_RE.match(email):
                    self.send_json(400, {"error": f"Please enter a valid KIIT email ID (e.g. name{ALLOWED_DOMAIN})."})
                    return
                if not password:
                    self.send_json(400, {"error": "Please enter your password."})
                    return

                user = conn.execute("SELECT * FROM users WHERE kiit_email = ?", (email,)).fetchone()
                if not user:
                    self.send_json(401, {
                        "code": "EMAIL_NOT_FOUND",
                        "error": "No account found for this KIIT email ID. Please register first."
                    })
                    return

                if user["locked_until"]:
                    locked_dt = dt.datetime.fromisoformat(user["locked_until"])
                    if locked_dt > utc_now():
                        self.send_json(429, {
                            "code": "ACCOUNT_LOCKED",
                            "error": "Too many wrong password attempts. Account temporarily locked for 15 minutes."
                        })
                        return

                if not verify_password(password, user["password_hash"], user["password_salt"]):
                    attempts = user["failed_attempts"] + 1
                    locked_until = None
                    if attempts >= MAX_FAILED_ATTEMPTS:
                        locked_until = (utc_now() + dt.timedelta(minutes=LOCK_MINUTES)).isoformat()
                    conn.execute(
                        "UPDATE users SET failed_attempts = ?, locked_until = ? WHERE id = ?",
                        (attempts, locked_until, user["id"]),
                    )
                    conn.commit()
                    if locked_until:
                        self.send_json(429, {
                            "code": "ACCOUNT_LOCKED",
                            "error": f"Wrong password ({MAX_FAILED_ATTEMPTS} failed attempts). Locked for {LOCK_MINUTES} minutes."
                        })
                    else:
                        left = MAX_FAILED_ATTEMPTS - attempts
                        self.send_json(401, {
                            "code": "WRONG_PASSWORD",
                            "error": f"Wrong password for {email}. {left} attempt(s) remaining."
                        })
                    return

                conn.execute(
                    "UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = ?",
                    (user["id"],),
                )
                token = create_session(conn, user["id"])
                conn.commit()
                self.send_json(200, {"token": token, "user": public_user(user)})
                return

            user, token = self.get_auth_user(conn)
            if not user:
                self.send_json(401, {"error": "Please sign in with your KIIT email ID."})
                return

            if path == "/api/auth/logout":
                conn.execute("DELETE FROM sessions WHERE token = ?", (token,))
                conn.commit()
                self.send_json(200, {"status": "LOGGED_OUT"})
                return

            if path == "/api/profile/tag":
                # Allows any logged-in member to update their own member tag (single Head enforced)
                raw_tag = str(data.get("memberTag", data.get("title", data.get("department", "")))).strip()
                member_tag, tag_err = canonical_member_tag(raw_tag)
                if tag_err or not member_tag:
                    self.send_json(400, {"error": tag_err or "Please select or enter a valid member tag."})
                    return
                role = infer_role_from_title(member_tag)
                if role == "ADMIN" and head_exists(conn, exclude_user_id=user["id"]):
                    self.send_json(409, {"error": "A Head is already assigned for this team. Only one Head is allowed."})
                    return
                conn.execute(
                    "UPDATE users SET title = ?, department = ?, role = ? WHERE id = ?",
                    (member_tag, member_tag, role, user["id"]),
                )
                conn.commit()
                bump_version()
                updated = conn.execute("SELECT * FROM users WHERE id = ?", (user["id"],)).fetchone()
                self.send_json(200, public_user(updated))
                return

            if path == "/api/members":
                if user["role"] != "ADMIN":
                    self.send_json(403, {"error": "Only the Head can add team members."})
                    return
                name = str(data.get("name", "")).strip()
                email = str(data.get("kiitEmail", "")).strip().lower()
                raw_tag = str(data.get("memberTag", data.get("title", data.get("department", "")))).strip()
                member_tag, tag_err = canonical_member_tag(raw_tag)
                password = str(data.get("password", "thrive123"))

                if not name or not EMAIL_RE.match(email):
                    self.send_json(400, {"error": f"Valid name and {ALLOWED_DOMAIN} email ID are required."})
                    return
                if tag_err or not member_tag:
                    self.send_json(400, {"error": tag_err or "Please select or enter a valid member tag."})
                    return
                role = infer_role_from_title(member_tag)
                if role == "ADMIN" and head_exists(conn):
                    self.send_json(409, {"error": "A Head is already assigned for this team. Only one Head is allowed."})
                    return
                if len(password) < 6:
                    self.send_json(400, {"error": "Temporary password must be at least 6 characters."})
                    return
                if conn.execute("SELECT id FROM users WHERE kiit_email = ?", (email,)).fetchone():
                    self.send_json(409, {"error": "A member with this KIIT email already exists."})
                    return

                pw_hash, pw_salt = hash_password(password)
                cur = conn.execute(
                    """
                    INSERT INTO users (name, kiit_email, password_hash, password_salt, role, title, department, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (name, email, pw_hash, pw_salt, role, member_tag, member_tag, utc_now().isoformat()),
                )
                conn.commit()
                bump_version()
                new_user = conn.execute("SELECT * FROM users WHERE id = ?", (cur.lastrowid,)).fetchone()
                self.send_json(201, public_user(new_user))
                return

            if path == "/api/tasks":
                if user["role"] != "ADMIN":
                    self.send_json(403, {"error": "Only the Head can assign new work."})
                    return
                title = str(data.get("title", "")).strip()
                area = normalize_domain(str(data.get("area", "Product Development")))
                assignee_raw = data.get("assigneeId")
                due = str(data.get("due", "")).strip()
                status = str(data.get("status", "Not Started")).strip()
                remarks = str(data.get("remarks", "")).strip()

                att_name = None
                att_path = None
                if data.get("attachmentData"):
                    att_name, att_path, att_err = save_pdf_attachment(
                        str(data.get("attachmentName", "task.pdf")),
                        str(data.get("attachmentData", "")),
                    )
                    if att_err:
                        self.send_json(400, {"error": att_err})
                        return
                    if not title and att_name:
                        title = re.sub(r"\.pdf$", "", att_name, flags=re.I).strip() or "Task PDF"

                if not title or status not in VALID_STATUSES:
                    remove_pdf_file(att_path)
                    self.send_json(400, {"error": "Please enter a task title or upload a PDF file."})
                    return

                # assigneeId = null or '' means AUTO-ASSIGN to ALL members in that domain!
                assignee_id = None
                if assignee_raw not in (None, "", "auto", 0, "0"):
                    assignee = conn.execute("SELECT id FROM users WHERE id = ?", (int(assignee_raw),)).fetchone()
                    if not assignee:
                        remove_pdf_file(att_path)
                        self.send_json(400, {"error": "Selected member does not exist."})
                        return
                    assignee_id = assignee["id"]

                now_iso = utc_now().isoformat()
                cur = conn.execute(
                    """
                    INSERT INTO tasks (title, area, assignee_id, assigned_by_id, due_date, status, remarks, attachment_name, attachment_path, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (title, area, assignee_id, user["id"], due or None, status, remarks, att_name, att_path, now_iso, now_iso),
                )
                conn.commit()
                bump_version()
                row = conn.execute(
                    """
                    SELECT t.*, u.name AS assignee_name, a.name AS assigned_by_name
                    FROM tasks t LEFT JOIN users u ON u.id = t.assignee_id JOIN users a ON a.id = t.assigned_by_id
                    WHERE t.id = ?
                    """,
                    (cur.lastrowid,),
                ).fetchone()
                self.send_json(201, task_dict(row))
                return

            if path == "/api/logs":
                work_date = str(data.get("date", today_iso())).strip() or today_iso()
                area = normalize_domain(str(data.get("area", user["department"])))
                work = str(data.get("work", "")).strip()
                status = str(data.get("status", "In Progress")).strip()
                remarks = str(data.get("remarks", "")).strip()
                hours_raw = data.get("hours")
                hours = float(hours_raw) if hours_raw not in (None, "") else None

                if not work or status not in VALID_STATUSES:
                    self.send_json(400, {"error": "Work summary and valid status are required."})
                    return

                cur = conn.execute(
                    """
                    INSERT INTO work_logs (user_id, work_date, area, hours, work, status, remarks, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (user["id"], work_date, area, hours, work, status, remarks, utc_now().isoformat()),
                )
                conn.commit()
                bump_version()
                row = conn.execute(
                    """
                    SELECT l.*, u.name AS user_name, u.department, u.title AS user_title
                    FROM work_logs l JOIN users u ON u.id = l.user_id
                    WHERE l.id = ?
                    """,
                    (cur.lastrowid,),
                ).fetchone()
                self.send_json(201, log_dict(row))
                return

            if path == "/api/records":
                rtype = str(data.get("recordType", "")).strip()
                title = str(data.get("title", "")).strip()
                detail = str(data.get("detail", "")).strip()
                status = str(data.get("status", "Not Started")).strip()
                if rtype not in VALID_RECORD_TYPES or not title:
                    self.send_json(400, {"error": "Valid recordType and title are required."})
                    return
                cur = conn.execute(
                    """
                    INSERT INTO records (record_type, title, detail, status, created_by_id, created_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (rtype, title, detail, status, user["id"], utc_now().isoformat()),
                )
                conn.commit()
                bump_version()
                row = conn.execute("SELECT * FROM records WHERE id = ?", (cur.lastrowid,)).fetchone()
                self.send_json(201, dict(row))
                return

        self.send_json(404, {"error": "Endpoint not found"})

    def do_PATCH(self) -> None:
        parsed = urlparse(self.path)
        m = re.match(r"^/api/tasks/(\d+)$", parsed.path)
        if not m:
            self.send_json(404, {"error": "Endpoint not found"})
            return
        task_id = int(m.group(1))
        data = self.read_json()
        if data is None:
            self.send_json(400, {"error": "Invalid JSON body"})
            return

        with get_conn() as conn:
            user, _ = self.get_auth_user(conn)
            if not user:
                self.send_json(401, {"error": "Unauthorized"})
                return

            row = conn.execute(
                """
                SELECT t.*, u.name AS assignee_name, a.name AS assigned_by_name
                FROM tasks t LEFT JOIN users u ON u.id = t.assignee_id JOIN users a ON a.id = t.assigned_by_id
                WHERE t.id = ?
                """,
                (task_id,),
            ).fetchone()
            if not row:
                self.send_json(404, {"error": "Task not found."})
                return

            tdict = task_dict(row)
            if user["role"] != "ADMIN" and not task_belongs_to_user(tdict, user):
                self.send_json(403, {"error": "You can only update tasks assigned to you or your domain."})
                return

            new_status = str(data.get("status", row["status"])).strip()
            if "completed" in data and "status" not in data:
                new_status = "Completed" if bool(data["completed"]) else "In Progress"
            if new_status not in VALID_STATUSES:
                self.send_json(400, {"error": "Invalid task status."})
                return
            new_remarks = str(data.get("remarks", row["remarks"])).strip()

            if user["role"] == "ADMIN":
                new_title = str(data.get("title", row["title"])).strip() or row["title"]
                new_area = normalize_domain(str(data.get("area", row["area"])))
                if "assigneeId" in data:
                    raw_a = data["assigneeId"]
                    new_assignee = None if raw_a in (None, "", "auto", 0, "0") else int(raw_a)
                else:
                    new_assignee = row["assignee_id"]
                new_due = str(data.get("due", row["due_date"] or "")).strip() or None
                new_att_name = row["attachment_name"]
                new_att_path = row["attachment_path"]
                if data.get("removeAttachment"):
                    remove_pdf_file(new_att_path)
                    new_att_name = None
                    new_att_path = None
                if data.get("attachmentData"):
                    saved_name, saved_path, att_err = save_pdf_attachment(
                        str(data.get("attachmentName", "task.pdf")),
                        str(data.get("attachmentData", "")),
                    )
                    if att_err:
                        self.send_json(400, {"error": att_err})
                        return
                    remove_pdf_file(new_att_path)
                    new_att_name = saved_name
                    new_att_path = saved_path
                conn.execute(
                    """
                    UPDATE tasks
                    SET title=?, area=?, assignee_id=?, due_date=?, status=?, remarks=?, attachment_name=?, attachment_path=?, updated_at=?
                    WHERE id=?
                    """,
                    (new_title, new_area, new_assignee, new_due, new_status, new_remarks, new_att_name, new_att_path, utc_now().isoformat(), task_id),
                )
            else:
                conn.execute(
                    "UPDATE tasks SET status=?, remarks=?, updated_at=? WHERE id=?",
                    (new_status, new_remarks, utc_now().isoformat(), task_id),
                )
            conn.commit()
            bump_version()
            updated = conn.execute(
                """
                SELECT t.*, u.name AS assignee_name, a.name AS assigned_by_name
                FROM tasks t LEFT JOIN users u ON u.id = t.assignee_id JOIN users a ON a.id = t.assigned_by_id
                WHERE t.id = ?
                """,
                (task_id,),
            ).fetchone()
            self.send_json(200, task_dict(updated))

    def do_PUT(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path != "/api/sprint":
            self.send_json(404, {"error": "Endpoint not found"})
            return
        data = self.read_json()
        if data is None:
            self.send_json(400, {"error": "Invalid JSON body"})
            return

        with get_conn() as conn:
            user, _ = self.get_auth_user(conn)
            if not user:
                self.send_json(401, {"error": "Unauthorized"})
                return
            if user["role"] != "ADMIN":
                self.send_json(403, {"error": "Only a Head / Admin can edit the sprint."})
                return

            name = str(data.get("name", "")).strip()
            goal = str(data.get("goal", "")).strip()
            start = str(data.get("start", "")).strip()
            end = str(data.get("end", "")).strip()
            if not name:
                self.send_json(400, {"error": "Sprint name is required."})
                return
            conn.execute(
                "UPDATE sprint SET name=?, goal=?, start_date=?, end_date=?, updated_at=? WHERE id=1",
                (name, goal, start, end, utc_now().isoformat()),
            )
            conn.commit()
            bump_version()
            self.send_json(200, {"name": name, "goal": goal, "start": start, "end": end})

    def do_DELETE(self) -> None:
        parsed = urlparse(self.path)
        m = re.match(r"^/api/tasks/(\d+)$", parsed.path)
        if not m:
            self.send_json(404, {"error": "Endpoint not found"})
            return
        task_id = int(m.group(1))
        with get_conn() as conn:
            user, _ = self.get_auth_user(conn)
            if not user:
                self.send_json(401, {"error": "Unauthorized"})
                return
            if user["role"] != "ADMIN":
                self.send_json(403, {"error": "Only the Head can delete tasks."})
                return
            att_row = conn.execute("SELECT attachment_path FROM tasks WHERE id = ?", (task_id,)).fetchone()
            conn.execute("DELETE FROM tasks WHERE id = ?", (task_id,))
            conn.commit()
            if att_row:
                remove_pdf_file(att_row["attachment_path"])
            bump_version()
            self.send_json(200, {"status": "DELETED"})


def main() -> None:
    init_db()
    server = ThreadingHTTPServer(("0.0.0.0", PORT), WorkspaceHandler)
    print(f"Thrive Workspace Backend running at http://localhost:{PORT}")
    print("No hardcoded users — members register with their own KIIT email ID and member tag.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down...")
        server.server_close()


if __name__ == "__main__":
    main()

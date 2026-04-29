from flask import Flask, request, jsonify, session
import sqlite3
import bcrypt
import time
import secrets
from datetime import timedelta
import re

app = Flask(__name__)
app.secret_key = "super_secret_key"

# ---------------- SESSION SECURITY ----------------
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SECURE=True,
    SESSION_COOKIE_SAMESITE="Strict",
    SESSION_COOKIE_NAME="secure_session"
)


@app.after_request
def set_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-XSS-Protection"] = "1; mode=block"
    return response


app.permanent_session_lifetime = timedelta(minutes=10)


# ---------------- DB ----------------
def get_db():
    conn = sqlite3.connect("users.db")
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()

    conn.execute("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        email TEXT UNIQUE,
        password_hash BLOB,
        role TEXT DEFAULT 'ANALYST',
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )
    """)

    conn.execute("""
    CREATE TABLE IF NOT EXISTS tickets (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        title TEXT,
        description TEXT,
        severity TEXT,
        status TEXT DEFAULT 'OPEN',
        owner_id INTEGER,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )
    """)

    conn.execute("""
    CREATE TABLE IF NOT EXISTS audit_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER,
        action TEXT,
        resource TEXT,
        resource_id TEXT,
        timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        ip_address TEXT
    )
    """)

    conn.execute("""
    CREATE TABLE IF NOT EXISTS password_resets (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        email TEXT,
        token TEXT,
        expires_at INTEGER
    )
    """)

    conn.commit()
    conn.close()


init_db()


# ---------------- PASSWORD POLICY ----------------
def is_strong_password(password):
    return (
            len(password) >= 8 and
            re.search(r"[A-Z]", password) and
            re.search(r"[0-9]", password)
    )


# ---------------- RATE LIMIT ----------------
login_attempts = {}
MAX_ATTEMPTS = 5
BLOCK_TIME = 60


# ---------------- AUDIT ----------------
def log_action(user_id, action, resource, resource_id=None):
    conn = get_db()
    conn.execute(
        "INSERT INTO audit_logs (user_id, action, resource, resource_id, ip_address) VALUES (?, ?, ?, ?, ?)",
        (user_id, action, resource, resource_id, request.remote_addr)
    )
    conn.commit()
    conn.close()


# ---------------- REGISTER ----------------
@app.route("/register", methods=["POST"])
def register():
    data = request.json or {}
    email = data.get("email")
    password = data.get("password")

    if not email or not password:
        return jsonify({"error": "Missing fields"}), 400

    if not re.match(r"[^@]+@[^@]+\.[^@]+", email):
        return jsonify({"error": "Invalid email"}), 400

    if not is_strong_password(password):
        return jsonify({"error": "Weak password"}), 400

    # bcrypt cu salt random
    hashed = bcrypt.hashpw(password.encode(), bcrypt.gensalt())

    conn = get_db()
    try:
        conn.execute(
            "INSERT INTO users (email, password_hash) VALUES (?, ?)",
            (email, hashed)
        )
        conn.commit()
        conn.close()

        log_action(None, "REGISTER", "auth", email)
        return jsonify({"message": "User created"})

    except sqlite3.IntegrityError:
        return jsonify({"error": "User exists"})


# ---------------- LOGIN ----------------
@app.route("/login", methods=["POST"])
def login():
    data = request.json or {}
    email = data.get("email")
    password = data.get("password")

    if not email or not password:
        return jsonify({"error": "Missing credentials"}), 400

    ip = request.remote_addr

    if ip in login_attempts:
        attempts, last_time = login_attempts[ip]
        if attempts >= MAX_ATTEMPTS and time.time() - last_time < BLOCK_TIME:
            return jsonify({"error": "Too many attempts"})

    conn = get_db()
    user = conn.execute(
        "SELECT * FROM users WHERE email=?", (email,)
    ).fetchone()

    if not user:
        bcrypt.checkpw(password.encode(), bcrypt.gensalt())
        log_action(None, "LOGIN_FAIL", "auth", email)
        return jsonify({"error": "Invalid credentials"})

    if not bcrypt.checkpw(password.encode(), user["password_hash"]):
        attempts, last_time = login_attempts.get(ip, (0, 0))

        # daca a trecut timpul se va da reset
        if time.time() - last_time > BLOCK_TIME:
            attempts = 0

        attempts += 1
        login_attempts[ip] = (attempts, time.time())

        log_action(user["id"], "LOGIN_FAIL", "auth", user["id"])

        return jsonify({"error": "Invalid credentials"})

    login_attempts[ip] = (0, time.time())

    session.clear()
    session.permanent = True
    session["user_id"] = user["id"]

    log_action(user["id"], "LOGIN_SUCCESS", "auth", user["id"])
    return jsonify({"message": "Logged in"})


# ---------------- LOGOUT ----------------
@app.route("/logout")
def logout():
    user_id = session.get("user_id")
    if user_id:
        log_action(user_id, "LOGOUT", "auth", user_id)

    session.clear()
    return jsonify({"message": "Logged out"})


# ---------------- PROFILE ----------------
@app.route("/profile")
def profile():
    if "user_id" not in session:
        return jsonify({"error": "Not logged in"})
    return jsonify({"user_id": session["user_id"]})


# ---------------- CREATE TICKET ----------------
@app.route("/tickets", methods=["POST"])
def create_ticket():
    if "user_id" not in session:
        return jsonify({"error": "Not logged in"})

    data = request.json or {}
    title = data.get("title")
    description = data.get("description")
    severity = data.get("severity")

    conn = get_db()

    cursor = conn.execute(
        "INSERT INTO tickets (title, description, severity, owner_id) VALUES (?, ?, ?, ?)",
        (title, description, severity, session["user_id"])
    )
    conn.commit()
    conn.close()

    ticket_id = cursor.lastrowid
    log_action(session["user_id"], "CREATE_TICKET", "ticket", ticket_id)

    return jsonify({"message": "Ticket created", "ticket_id": ticket_id})


# ---------------- VIEW TICKETS ----------------
@app.route("/tickets", methods=["GET"])
def get_tickets():
    if "user_id" not in session:
        return jsonify({"error": "Not logged in"})

    conn = get_db()
    tickets = conn.execute(
        "SELECT * FROM tickets WHERE owner_id=?",
        (session["user_id"],)
    ).fetchall()

    log_action(session["user_id"], "VIEW_TICKETS", "ticket")
    return jsonify([dict(t) for t in tickets])


# ---------------- EDIT TICKET ----------------
@app.route("/tickets/<int:id>", methods=["PUT"])
def edit_ticket(id):
    if "user_id" not in session:
        return jsonify({"error": "Not logged in"})

    conn = get_db()

    user = conn.execute(
        "SELECT * FROM users WHERE id=?", (session["user_id"],)
    ).fetchone()

    ticket = conn.execute(
        "SELECT * FROM tickets WHERE id=?", (id,)
    ).fetchone()

    if not ticket:
        return jsonify({"error": "Not found"}), 404

    if user["role"] != "ADMIN" and ticket["owner_id"] != user["id"]:
        return jsonify({"error": "Unauthorized"}), 403

    data = request.json or {}
    new_status = data.get("status")

    conn.execute(
        "UPDATE tickets SET status=?, updated_at=CURRENT_TIMESTAMP WHERE id=?",
        (new_status, id)
    )
    conn.commit()
    conn.close()

    log_action(user["id"], "EDIT_TICKET", "ticket", id)
    return jsonify({"message": "Updated"})


# ---------------- SEARCH ----------------
@app.route("/tickets/search")
def search():
    if "user_id" not in session:
        return jsonify({"error": "Not logged in"})

    q = request.args.get("q", "")

    conn = get_db()
    results = conn.execute(
        "SELECT * FROM tickets WHERE title LIKE ? AND owner_id=?",
        (f"%{q}%", session["user_id"])
    ).fetchall()

    log_action(session["user_id"], "SEARCH_TICKETS", "ticket")
    return jsonify([dict(r) for r in results])


# ---------------- RESET PASSWORD ----------------
@app.route("/forgot", methods=["POST"])
def forgot():
    data = request.json or {}
    email = data.get("email")

    if not email:
        return jsonify({"error": "Email required"}), 400

    conn = get_db()
    conn.execute("DELETE FROM password_resets WHERE email=?", (email,))

    user = conn.execute(
        "SELECT * FROM users WHERE email=?", (email,)
    ).fetchone()

    # obtinere ticket randomizat cu expirare in 300 de secunde
    token = secrets.token_urlsafe(32)

    conn.execute(
        "INSERT INTO password_resets (email, token, expires_at) VALUES (?, ?, ?)",
        (email, token, int(time.time()) + 300)
    )
    conn.commit()
    conn.close()

    log_action(user["id"] if user else None, "RESET_REQUEST", "auth", email)
    return jsonify({"reset_token": token})


@app.route("/reset", methods=["POST"])
def reset():
    data = request.json or {}
    token = data.get("token")
    new_password = data.get("new_password")

    if not token or not new_password:
        return jsonify({"error": "Missing data"}), 400

    if not is_strong_password(new_password):
        return jsonify({"error": "Weak password"}), 400

    conn = get_db()

    row = conn.execute(
        "SELECT * FROM password_resets WHERE token=?",
        (token,)
    ).fetchone()

    if not row:
        return jsonify({"error": "Invalid token"})

    # stergere token expirat
    if time.time() > row["expires_at"]:
        conn.execute("DELETE FROM password_resets WHERE token=?", (token,))
        conn.commit()
        return jsonify({"error": "Token expired"})

    email = row["email"]

    hashed = bcrypt.hashpw(new_password.encode(), bcrypt.gensalt())

    conn.execute(
        "UPDATE users SET password_hash=? WHERE email=?",
        (hashed, email)
    )

    # token unic
    conn.execute(
        "DELETE FROM password_resets WHERE token=?",
        (token,)
    )

    conn.commit()

    user = conn.execute(
        "SELECT * FROM users WHERE email=?", (email,)
    ).fetchone()

    if user:
        log_action(user["id"], "RESET_PASSWORD", "auth", user["id"])

    return jsonify({"message": "Password reset"})


# ---------------- RUN ----------------
if __name__ == "__main__":
    app.run(debug=True)
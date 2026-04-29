from flask import Flask, request, jsonify, session
import sqlite3

app = Flask(__name__)
app.secret_key = "secret123"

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
        password TEXT
    )
    """)

    conn.execute("""
    CREATE TABLE IF NOT EXISTS tickets (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        title TEXT,
        owner TEXT
    )
    """)

    conn.commit()
    conn.close()

init_db()

# ---------------- REGISTER ----------------
@app.route("/register", methods=["POST"])
def register():
    data = request.json
    email = data["email"]
    password = data["password"]

    # fara validare parola
    conn = get_db()

    try:
        conn.execute(
            "INSERT INTO users (email, password) VALUES (?, ?)",
            (email, password)
        )
        conn.commit()
        conn.close()  

        return jsonify({"message": "User created"})

    except sqlite3.IntegrityError:
        return jsonify({"error": "User exists"})

    except Exception as e:
        return jsonify({"error": str(e)})

# ---------------- LOGIN ----------------
@app.route("/login", methods=["POST"])
def login():
    data = request.json
    email = data["email"]
    password = data["password"]

    conn = get_db()

    # SQL injection
    query = f"SELECT * FROM users WHERE email = '{email}'"
    user = conn.execute(query).fetchone()

    # user enumeration
    if not user:
        return jsonify({"error": "User not found"})

    if user["password"] != password:
        return jsonify({"error": "Wrong password"})

    # sesiune nesecurizata
    session["user"] = email

    return jsonify({"message": "Logged in"})

# ---------------- PROFILE ----------------
@app.route("/profile")
def profile():
    if "user" not in session:
        return jsonify({"error": "Not logged in"})
    return jsonify({"user": session["user"]})

# ---------------- LOGOUT ----------------
@app.route("/logout")
def logout():
    session.clear()
    return jsonify({"message": "Logged out"})

# ---------------- CREATE TICKET ----------------
@app.route("/tickets", methods=["POST"])
def create_ticket():
    if "user" not in session:
        return jsonify({"error": "Not logged in"})

    title = request.json["title"]

    conn = get_db()
    conn.execute(
        "INSERT INTO tickets (title, owner) VALUES (?, ?)",
        (title, session["user"])
    )
    conn.commit()
    conn.close() 
    
    return jsonify({"message": "Ticket created"})

# ---------------- EDIT TICKET ----------------
@app.route("/tickets/<int:id>", methods=["PUT"])
def edit_ticket(id):
    if "user" not in session:
        return jsonify({"error": "Not logged in"})

    data = request.json
    new_title = data.get("title")

    conn = get_db()

    # nu verifica ownership
    conn.execute(
        "UPDATE tickets SET title=? WHERE id=?",
        (new_title, id)
    )
    conn.commit()
    conn.close()

    return jsonify({"message": "Ticket updated"})
# ---------------- VIEW TICKETS ----------------
@app.route("/tickets", methods=["GET"])
def get_tickets():
    if "user" not in session:
        return jsonify({"error": "Not logged in"})

    conn = get_db()

    # fara ownership check (IDOR)
    tickets = conn.execute("SELECT * FROM tickets").fetchall()

    return jsonify([dict(t) for t in tickets])

# ---------------- SEARCH (SQL INJECTION) ----------------
@app.route("/search")
def search():
    q = request.args.get("q")

    conn = get_db()

    # SQL injection
    query = f"SELECT * FROM tickets WHERE title LIKE '%{q}%'"
    results = conn.execute(query).fetchall()

    return jsonify([dict(r) for r in results])

# ---------------- RESET PASSWORD ----------------
reset_tokens = {}

@app.route("/forgot", methods=["POST"])
def forgot():
    email = request.json["email"]

    # token predictibil
    token = "reset_" + email

    # fara expirare
    reset_tokens[token] = email

    return jsonify({"reset_token": token})

@app.route("/reset", methods=["POST"])
def reset():
    token = request.json["token"]
    new_password = request.json["new_password"]

    if token not in reset_tokens:
        return jsonify({"error": "Invalid token"})

    email = reset_tokens[token]

    conn = get_db()
    conn.execute(
        "UPDATE users SET password=? WHERE email=?",
        (new_password, email)  # fara hash
    )
    conn.commit()
    conn.close() 
    
    # token reutilizabil
    return jsonify({"message": "Password reset"})

# ---------------- RUN ----------------
if __name__ == "__main__":
    app.run(debug=True)
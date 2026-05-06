import os
import sqlite3
import subprocess
from datetime import datetime

from flask import Flask, render_template, request, send_from_directory


BASE_DIR = os.path.abspath(os.path.dirname(__file__))
UPLOAD_DIR = os.path.join(BASE_DIR, "uploads")
DATA_DIR = os.path.join(BASE_DIR, "data")
DB_PATH = os.path.join(DATA_DIR, "vulnapp.db")
LOG_PATH = os.path.join(BASE_DIR, "vulnapp.log")

ALLOWED_WEAK_EXTENSIONS = {".txt", ".html", ".php", ".phtml", ".sh"}

app = Flask(__name__)
app.config["UPLOAD_FOLDER"] = UPLOAD_DIR


def ensure_directories():
    os.makedirs(UPLOAD_DIR, exist_ok=True)
    os.makedirs(DATA_DIR, exist_ok=True)


def log_event(event_type, user_input=""):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    source_ip = request.remote_addr or "unknown"
    route = request.path
    cleaned_input = str(user_input).replace("\n", "\\n").replace("\r", "\\r")
    line = (
        f'{timestamp} source={source_ip} route={route} '
        f'event={event_type} input="{cleaned_input}"\n'
    )
    with open(LOG_PATH, "a", encoding="utf-8") as log_file:
        log_file.write(line)


def init_db():
    ensure_directories()
    with sqlite3.connect(DB_PATH) as conn:
        cur = conn.cursor()
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                password TEXT NOT NULL,
                role TEXT NOT NULL
            )
            """
        )
        demo_users = [
            ("admin", "admin123", "admin"),
            ("student", "student123", "user"),
        ]
        cur.executemany(
            """
            INSERT OR IGNORE INTO users (username, password, role)
            VALUES (?, ?, ?)
            """,
            demo_users,
        )
        conn.commit()


@app.before_request
def log_page_visit():
    if request.endpoint != "static":
        log_event("page_visit")


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/upload", methods=["GET", "POST"])
def upload():
    if request.method == "POST":
        uploaded_file = request.files.get("file")
        if not uploaded_file or uploaded_file.filename == "":
            log_event("file_upload_attempt", "no file selected")
            return render_template(
                "upload_result.html",
                success=False,
                message="No file selected.",
                filename="",
                public_url="",
                upload_dir=UPLOAD_DIR,
            )

        filename = uploaded_file.filename
        _, extension = os.path.splitext(filename.lower())
        log_event("file_upload_attempt", filename)

        # Intentionally vulnerable: weak extension checks and no secure_filename().
        if extension not in ALLOWED_WEAK_EXTENSIONS:
            return render_template(
                "upload_result.html",
                success=False,
                message="Weak validation rejected this extension for the demo list.",
                filename=filename,
                public_url="",
                upload_dir=UPLOAD_DIR,
            )

        save_path = os.path.join(app.config["UPLOAD_FOLDER"], filename)
        uploaded_file.save(save_path)
        log_event("file_uploaded", filename)
        return render_template(
            "upload_result.html",
            success=True,
            message="File uploaded with intentionally weak validation.",
            filename=filename,
            public_url=f"/uploads/{filename}",
            upload_dir=UPLOAD_DIR,
        )

    return render_template("upload.html", allowed_extensions=sorted(ALLOWED_WEAK_EXTENSIONS))


@app.route("/uploads/<path:filename>")
def uploaded_file(filename):
    log_event("uploaded_file_requested", filename)
    return send_from_directory(app.config["UPLOAD_FOLDER"], filename)


@app.route("/xss", methods=["GET", "POST"])
def xss():
    reflected_value = ""
    if request.method == "POST":
        reflected_value = request.form.get("message", "")
        log_event("xss_submission", reflected_value)
    return render_template("xss.html", reflected_value=reflected_value)


@app.route("/command", methods=["GET", "POST"])
def command():
    if request.method == "POST":
        target = request.form.get("target", "")
        # Intentionally vulnerable: user input is concatenated into a shell command.
        command_text = f"ping -c 2 {target}"
        log_event("command_execution", target)
        completed = subprocess.run(
            command_text,
            shell=True,
            capture_output=True,
            text=True,
            timeout=15,
        )
        output = completed.stdout + completed.stderr
        return render_template(
            "command_result.html",
            command_text=command_text,
            output=output,
            return_code=completed.returncode,
        )
    return render_template("command.html")


@app.route("/sqli", methods=["GET", "POST"])
def sqli():
    result = None
    query = ""
    rows = []
    username = ""

    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        # Intentionally vulnerable: unsafe SQL string formatting for lab demonstration.
        query = (
            "SELECT username, role FROM users "
            f"WHERE username = '{username}' AND password = '{password}'"
        )
        log_event("sql_login_attempt", f"username={username}")

        with sqlite3.connect(DB_PATH) as conn:
            cur = conn.cursor()
            try:
                rows = cur.execute(query).fetchall()
                result = "Login succeeded." if rows else "Login failed."
            except sqlite3.Error as error:
                result = f"SQL error: {error}"

    return render_template(
        "sqli_login.html",
        result=result,
        query=query,
        rows=rows,
        username=username,
    )


if __name__ == "__main__":
    ensure_directories()
    init_db()
    app.run(host="0.0.0.0", port=5000, debug=True)

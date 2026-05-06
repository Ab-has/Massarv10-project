import ipaddress
import os
import sqlite3
import subprocess
import uuid
from datetime import datetime
from pathlib import Path

from flask import abort, Flask, render_template, request, send_from_directory
from werkzeug.exceptions import RequestEntityTooLarge
from werkzeug.utils import secure_filename


BASE_DIR = Path(__file__).resolve().parent
UPLOAD_DIR = BASE_DIR / "uploads"
DATA_DIR = BASE_DIR / "data"
DB_PATH = DATA_DIR / "vulnapp.db"
LOG_PATH = BASE_DIR / "vulnapp.log"

ALLOWED_EXTENSIONS = {"txt", "png", "jpg", "jpeg", "pdf"}
MAX_UPLOAD_SIZE = 2 * 1024 * 1024

app = Flask(__name__)
app.config["UPLOAD_FOLDER"] = UPLOAD_DIR
app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD_SIZE


def ensure_directories():
    UPLOAD_DIR.mkdir(exist_ok=True)
    DATA_DIR.mkdir(exist_ok=True)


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


def allowed_file(filename):
    if "." not in filename:
        return False
    extension = filename.rsplit(".", 1)[1].lower()
    return extension in ALLOWED_EXTENSIONS


def safe_random_filename(original_filename):
    cleaned = secure_filename(original_filename)
    if "." not in cleaned:
        raise ValueError("Invalid filename")
    extension = cleaned.rsplit(".", 1)[1].lower()
    if extension not in ALLOWED_EXTENSIONS:
        raise ValueError("File type not allowed")
    return f"{uuid.uuid4().hex}.{extension}"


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
            ), 400

        filename = uploaded_file.filename
        log_event("file_upload_attempt", filename)

        if not allowed_file(filename):
            return render_template(
                "upload_result.html",
                success=False,
                message="File type rejected. Allowed types: txt, png, jpg, jpeg, pdf.",
                filename=filename,
                public_url="",
                upload_dir=UPLOAD_DIR,
            ), 400

        try:
            stored_name = safe_random_filename(filename)
        except ValueError:
            return render_template(
                "upload_result.html",
                success=False,
                message="Invalid filename.",
                filename=filename,
                public_url="",
                upload_dir=UPLOAD_DIR,
            ), 400

        save_path = UPLOAD_DIR / stored_name
        uploaded_file.save(save_path)
        log_event("file_uploaded", f"original={filename} stored={stored_name}")
        return render_template(
            "upload_result.html",
            success=True,
            message="File uploaded successfully.",
            filename=stored_name,
            public_url=f"/uploads/{stored_name}",
            upload_dir=UPLOAD_DIR,
        )

    return render_template("upload.html", allowed_extensions=sorted(ALLOWED_EXTENSIONS))


@app.route("/uploads/<path:filename>")
def uploaded_file(filename):
    safe_name = secure_filename(filename)
    file_path = (UPLOAD_DIR / safe_name).resolve()
    uploads_root = UPLOAD_DIR.resolve()

    if not safe_name or uploads_root not in file_path.parents or not file_path.exists():
        abort(404)

    log_event("uploaded_file_requested", safe_name)
    return send_from_directory(UPLOAD_DIR, safe_name, as_attachment=True)


@app.errorhandler(RequestEntityTooLarge)
def handle_large_upload(error):
    return render_template(
        "upload_result.html",
        success=False,
        message="File too large. Maximum upload size is 2 MB.",
        filename="",
        public_url="",
        upload_dir=UPLOAD_DIR,
    ), 413


@app.route("/xss", methods=["GET", "POST"])
def xss():
    reflected_value = request.values.get("message", "")
    if reflected_value:
        log_event("xss_submission", reflected_value)
    return render_template("xss.html", reflected_value=reflected_value)


@app.route("/command", methods=["GET", "POST"])
def command():
    if request.method == "POST":
        target = request.form.get("target", "").strip()
        log_event("command_execution", target)

        try:
            ipaddress.ip_address(target)
        except ValueError:
            return render_template(
                "command_result.html",
                command_text="Rejected",
                output="",
                return_code="N/A",
                error="Invalid input. Only valid IP addresses are allowed after remediation.",
            ), 400

        executed_command = ["ping", "-c", "2", target]
        command_text = " ".join(executed_command)

        try:
            completed = subprocess.run(
                executed_command,
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return render_template(
                "command_result.html",
                command_text=command_text,
                output="",
                return_code="N/A",
                error="Command timed out.",
            ), 408

        output = completed.stdout + completed.stderr
        return render_template(
            "command_result.html",
            command_text=command_text,
            output=output,
            return_code=completed.returncode,
            error=None,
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

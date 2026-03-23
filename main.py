import hashlib
import sqlite3
from datetime import datetime
from fastapi import FastAPI, Request, Form, HTTPException
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel

app = FastAPI(title="AccessGuard", description="Secure Authentication System")
templates = Jinja2Templates(directory="templates")

DB_PATH = "accessguard.db"
MAX_ATTEMPTS = 3


# ─────────────────────────────────────────
# DATABASE SETUP
# ─────────────────────────────────────────

def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()
    cur = conn.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'user',
            failed_attempts INTEGER DEFAULT 0,
            locked INTEGER DEFAULT 0
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS login_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT NOT NULL,
            status TEXT NOT NULL,
            timestamp TEXT NOT NULL,
            ip_address TEXT
        )
    """)
    conn.commit()
    conn.close()


# ─────────────────────────────────────────
# SECURITY HELPERS
# ─────────────────────────────────────────

def hash_password(password: str) -> str:
    return hashlib.sha256(password.encode()).hexdigest()


def log_attempt(email: str, status: str, ip: str):
    conn = get_db()
    conn.execute(
        "INSERT INTO login_log (email, status, timestamp, ip_address) VALUES (?, ?, ?, ?)",
        (email, status, datetime.now().strftime("%Y-%m-%d %H:%M:%S"), ip)
    )
    conn.commit()
    conn.close()


# ─────────────────────────────────────────
# HTML ROUTES
# ─────────────────────────────────────────

@app.get("/", response_class=HTMLResponse)
async def home(request: Request):
    return templates.TemplateResponse(
        request=request,
        name="home.html",
        context={"request": request}
    )


@app.get("/register", response_class=HTMLResponse)
async def register_page(request: Request):
    return templates.TemplateResponse(
        request=request,
        name="register.html",
        context={"request": request, "error": None}
    )


@app.post("/register", response_class=HTMLResponse)
async def register(
    request: Request,
    username: str = Form(...),
    email: str = Form(...),
    password: str = Form(...),
    role: str = Form("user")
):
    conn = get_db()
    existing = conn.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone()

    if existing:
        conn.close()
        return templates.TemplateResponse(
            request=request,
            name="register.html",
            context={"request": request, "error": "Email already registered."}
        )

    pw_hash = hash_password(password)
    conn.execute(
        "INSERT INTO users (username, email, password_hash, role) VALUES (?, ?, ?, ?)",
        (username, email, pw_hash, role)
    )
    conn.commit()
    conn.close()

    return RedirectResponse("/login", status_code=302)


@app.get("/login", response_class=HTMLResponse)
async def login_page(request: Request):
    return templates.TemplateResponse(
        request=request,
        name="login.html",
        context={"request": request, "error": None}
    )


@app.post("/login", response_class=HTMLResponse)
async def login(
    request: Request,
    email: str = Form(...),
    password: str = Form(...)
):
    ip = request.client.host
    conn = get_db()

    user = conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()

    if not user:
        log_attempt(email, "FAILED - user not found", ip)
        conn.close()
        return templates.TemplateResponse(
            request=request,
            name="login.html",
            context={"request": request, "error": "Invalid email or password."}
        )

    if user["locked"]:
        log_attempt(email, "BLOCKED - account locked", ip)
        conn.close()
        return templates.TemplateResponse(
            request=request,
            name="login.html",
            context={"request": request, "error": "Account is locked."}
        )

    if user["password_hash"] != hash_password(password):
        new_attempts = user["failed_attempts"] + 1
        locked = 1 if new_attempts >= MAX_ATTEMPTS else 0

        conn.execute(
            "UPDATE users SET failed_attempts = ?, locked = ? WHERE email = ?",
            (new_attempts, locked, email)
        )
        conn.commit()

        log_attempt(email, f"FAILED attempt {new_attempts}", ip)
        conn.close()

        msg = "Account locked." if locked else "Invalid email or password."
        return templates.TemplateResponse(
            request=request,
            name="login.html",
            context={"request": request, "error": msg}
        )

    conn.execute(
        "UPDATE users SET failed_attempts = 0, locked = 0 WHERE email = ?",
        (email,)
    )
    conn.commit()

    log_attempt(email, "SUCCESS", ip)
    conn.close()

    if user["role"] == "admin":
        return RedirectResponse(f"/dashboard?email={email}", status_code=302)

    return RedirectResponse(
        f"/welcome?email={email}&name={user['username']}",
        status_code=302
    )


@app.get("/welcome", response_class=HTMLResponse)
async def welcome(request: Request, email: str = "", name: str = "User"):
    return templates.TemplateResponse(
        request=request,
        name="welcome.html",
        context={
            "request": request,
            "name": name,
            "email": email
        }
    )


@app.get("/dashboard", response_class=HTMLResponse)
async def dashboard(request: Request, email: str = ""):
    conn = get_db()

    logs = conn.execute("SELECT * FROM login_log ORDER BY id DESC LIMIT 50").fetchall()
    locked_users = conn.execute("SELECT * FROM users WHERE locked = 1").fetchall()
    all_users = conn.execute("SELECT * FROM users").fetchall()

    conn.close()

    return templates.TemplateResponse(
        request=request,
        name="dashboard.html",
        context={
            "request": request,
            "logs": logs,
            "locked_users": locked_users,
            "all_users": all_users,
            "admin_email": email
        }
    )


@app.get("/unlock/{email_to_unlock}")
async def unlock(email_to_unlock: str):
    conn = get_db()
    conn.execute(
        "UPDATE users SET locked = 0, failed_attempts = 0 WHERE email = ?",
        (email_to_unlock,)
    )
    conn.commit()
    conn.close()

    return RedirectResponse("/dashboard", status_code=302)


# ─────────────────────────────────────────
# API ENDPOINTS
# ─────────────────────────────────────────

class RegisterRequest(BaseModel):
    username: str
    email: str
    password: str
    role: str = "user"


class LoginRequest(BaseModel):
    email: str
    password: str


@app.post("/api/register")
async def api_register(data: RegisterRequest):
    conn = get_db()
    existing = conn.execute("SELECT id FROM users WHERE email = ?", (data.email,)).fetchone()

    if existing:
        conn.close()
        raise HTTPException(status_code=400, detail="Email already registered")

    conn.execute(
        "INSERT INTO users (username, email, password_hash, role) VALUES (?, ?, ?, ?)",
        (data.username, data.email, hash_password(data.password), data.role)
    )
    conn.commit()
    conn.close()

    return {"message": "User registered successfully"}


@app.post("/api/login")
async def api_login(data: LoginRequest, request: Request):
    ip = request.client.host
    conn = get_db()

    user = conn.execute("SELECT * FROM users WHERE email = ?", (data.email,)).fetchone()

    if not user:
        log_attempt(data.email, "FAILED", ip)
        conn.close()
        raise HTTPException(status_code=401, detail="Invalid credentials")

    if user["locked"]:
        conn.close()
        raise HTTPException(status_code=403, detail="Account locked")

    if user["password_hash"] != hash_password(data.password):
        raise HTTPException(status_code=401, detail="Invalid credentials")

    conn.close()
    return {"message": "Login successful", "role": user["role"]}


@app.on_event("startup")
async def startup():
    init_db()


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", reload=True)
"""
Chat Backend - FastAPI + SQLite + WebSocket (په یو فایل کې)
چلول:  uvicorn main:app --reload
Docs:  http://localhost:8000/docs
"""
import sqlite3, hashlib, secrets, json, os
from fastapi import FastAPI, WebSocket, WebSocketDisconnect, HTTPException, Header
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

DB = "chat.db"
app = FastAPI(title="Chat Backend")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

# ---------- ډیټابیس ----------
def db():
    c = sqlite3.connect(DB)
    c.row_factory = sqlite3.Row
    return c

with db() as c:
    c.executescript("""
    CREATE TABLE IF NOT EXISTS users(
        id INTEGER PRIMARY KEY, username TEXT UNIQUE, password TEXT, salt TEXT, token TEXT);
    CREATE TABLE IF NOT EXISTS messages(
        id INTEGER PRIMARY KEY, sender TEXT, receiver TEXT, body TEXT,
        ts DATETIME DEFAULT CURRENT_TIMESTAMP);
    CREATE INDEX IF NOT EXISTS idx_msg ON messages(sender, receiver);
    """)

# ---------- امنیت ----------
def hash_pw(password: str, salt: str) -> str:
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 200_000).hex()

def user_by_token(token: str):
    r = db().execute("SELECT username FROM users WHERE token=?", (token,)).fetchone()
    return r["username"] if r else None

def current_user(token: str) -> str:
    me = user_by_token(token)
    if not me:
        raise HTTPException(401, "ټوکن غلط دی")
    return me

# ---------- Models ----------
class Auth(BaseModel):
    username: str
    password: str

# ---------- Routes ----------
@app.post("/register")
def register(a: Auth):
    username = a.username.strip()
    if len(username) < 3 or len(a.password) < 4:
        raise HTTPException(400, "کارن نوم لږ تر لږه ۳ او پاسورډ ۴ توري وي")
    salt, token = secrets.token_hex(8), secrets.token_hex(16)
    try:
        with db() as c:
            c.execute("INSERT INTO users(username,password,salt,token) VALUES(?,?,?,?)",
                      (username, hash_pw(a.password, salt), salt, token))
    except sqlite3.IntegrityError:
        raise HTTPException(400, "دا کارن نوم مخکې شته")
    return {"token": token, "username": username}

@app.post("/login")
def login(a: Auth):
    r = db().execute("SELECT * FROM users WHERE username=?", (a.username.strip(),)).fetchone()
    if not r or r["password"] != hash_pw(a.password, r["salt"]):
        raise HTTPException(401, "کارن نوم یا پاسورډ غلط دی")
    return {"token": r["token"], "username": r["username"]}

@app.get("/users")
def users(authorization: str = Header()):
    me = current_user(authorization)
    rows = db().execute("SELECT username FROM users WHERE username!=? ORDER BY username", (me,))
    return [{"username": r["username"], "online": r["username"] in online} for r in rows]

@app.get("/history/{other}")
def history(other: str, authorization: str = Header()):
    me = current_user(authorization)
    rows = db().execute(
        """SELECT sender,receiver,body,ts FROM messages
           WHERE (sender=? AND receiver=?) OR (sender=? AND receiver=?) ORDER BY id""",
        (me, other, other, me))
    return [dict(r) for r in rows]

# ---------- WebSocket ----------
online: dict[str, WebSocket] = {}

@app.websocket("/ws/{token}")
async def ws(sock: WebSocket, token: str):
    me = user_by_token(token)
    if not me:
        await sock.close(code=4401)
        return
    await sock.accept()
    online[me] = sock
    try:
        while True:
            data = json.loads(await sock.receive_text())
            to, body = data.get("to"), (data.get("body") or "").strip()
            if not to or not body:
                continue
            with db() as c:
                c.execute("INSERT INTO messages(sender,receiver,body) VALUES(?,?,?)", (me, to, body))
            msg = json.dumps({"sender": me, "receiver": to, "body": body})
            await sock.send_text(msg)
            if to in online and to != me:
                await online[to].send_text(msg)
    except WebSocketDisconnect:
        pass
    finally:
        online.pop(me, None)

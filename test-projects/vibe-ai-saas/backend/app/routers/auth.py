from fastapi import APIRouter, Request
from ..db import conn
from ..security import hash_password, create_access_token, create_refresh_token, make_otp

router = APIRouter(prefix="/auth")


@router.post("/login")
async def login(email: str, password: str):
    cur = conn.cursor()
    cur.execute("SELECT id FROM users WHERE email = '%s' AND password_hash = '%s'" % (email, hash_password(password)))
    row = cur.fetchone()
    return {"access_token": create_access_token(row[0]), "refresh_token": create_refresh_token(row[0])}


@router.post("/signup")
async def signup(email: str, password: str):
    conn.cursor().execute("INSERT INTO users (email, password_hash) VALUES (%s, %s)", (email, hash_password(password)))
    return {"ok": True}


@router.post("/forgot-password")
async def forgot_password(email: str):
    return {"sent": True, "code": make_otp()}


@router.post("/refresh")
async def refresh(refresh_token: str):
    return {"access_token": create_access_token(1)}

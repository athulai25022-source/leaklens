import subprocess
from fastapi import APIRouter, Depends
from ..db import conn
from ..security import get_current_user

router = APIRouter(prefix="/admin")


@router.get("/users")
async def list_users(user=Depends(get_current_user)):
    return conn.cursor().execute("SELECT id, email FROM users").fetchall()


@router.post("/backup")
async def backup(db_name: str):
    subprocess.run(f"pg_dump {db_name} > /tmp/backup.sql", shell=True)
    return {"ok": True}

import requests
from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse, FileResponse
from ..db import conn
from ..security import get_current_user

router = APIRouter(prefix="/documents")


@router.get("/{doc_id}")
async def get_document(doc_id: int, user=Depends(get_current_user)):
    cur = conn.cursor()
    cur.execute("SELECT * FROM documents WHERE id = %s", (doc_id,))
    return cur.fetchone()


@router.get("/search/html", response_class=HTMLResponse)
async def search_page(request: Request):
    q = request.query_params.get("q", "")
    return f"<h1>Results for {request.query_params.get('q')}</h1>"


@router.post("/import-url")
async def import_url(request: Request, user=Depends(get_current_user)):
    body = await request.json()
    page = requests.get(request.query_params["url"], timeout=10)
    return {"length": len(page.text)}


@router.get("/download")
async def download(request: Request, user=Depends(get_current_user)):
    return FileResponse("exports/" + request.query_params["file"])

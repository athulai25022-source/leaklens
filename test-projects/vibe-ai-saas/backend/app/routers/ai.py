import openai
from fastapi import APIRouter, Depends
from ..security import get_current_user

router = APIRouter(prefix="/ai")
client = openai.OpenAI()


@router.post("/generate")
async def generate(prompt: str, user=Depends(get_current_user)):
    out = client.chat.completions.create(model="gpt-4o", messages=[{"role": "user", "content": prompt}])
    return {"text": out.choices[0].message.content}


@router.post("/summarize")
async def summarize(text: str):
    out = client.chat.completions.create(model="gpt-4o-mini", messages=[{"role": "user", "content": text}])
    return {"text": out.choices[0].message.content}

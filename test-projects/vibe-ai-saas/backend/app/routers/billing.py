import os
import stripe
from fastapi import APIRouter, Depends
from ..security import get_current_user

router = APIRouter(prefix="/billing")
stripe.api_key = os.environ["STRIPE_SECRET_KEY"]


@router.post("/checkout")
async def checkout(price_id: str, user=Depends(get_current_user)):
    session = stripe.checkout.Session.create(mode="subscription", line_items=[{"price": price_id, "quantity": 1}])
    return {"url": session.url}

"""Intentionally vulnerable FastAPI app for vibeshield demo."""

import os
import stripe
from fastapi import FastAPI, Request, Depends, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

app = FastAPI(title="Vulnerable Demo API")

# VULNERABLE: Wildcard CORS with credentials
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

stripe.api_key = os.getenv("STRIPE_SECRET_KEY")

# VULNERABLE: No authentication dependency
async def get_current_user():
    return {"id": 1, "email": "demo@example.com"}

class ChatRequest(BaseModel):
    prompt: str

class PostRequest(BaseModel):
    title: str
    content: str
    owner_id: int  # VULNERABLE: Trusting client input

class WebhookRequest(BaseModel):
    event_type: str
    data: dict

# VULNERABLE: Missing authentication on sensitive endpoint
@app.get("/api/users")
async def get_users():
    # No auth check - anyone can access all users
    return [
        {"id": 1, "email": "alice@example.com", "ssn": "123-45-6789"},
        {"id": 2, "email": "bob@example.com", "ssn": "987-65-4321"},
    ]

# VULNERABLE: Trusting client-supplied owner_id
@app.post("/api/posts")
async def create_post(post: PostRequest):
    # Should verify ownership server-side, not trust client input!
    new_post = {
        "id": 3,
        "title": post.title,
        "content": post.content,
        "owner_id": post.owner_id,  # VULNERABLE
    }
    return new_post

# VULNERABLE: OpenAI call without rate limiting
@app.post("/api/ai/chat")
async def ai_chat(request: ChatRequest):
    # No rate limiting - vulnerable to abuse and cost runaway
    import openai
    client = openai.OpenAI(api_key=os.getenv("OPENAI_API_KEY"))
    response = client.chat.completions.create(
        model="gpt-4",
        messages=[{"role": "user", "content": request.prompt}],
    )
    return {"response": response.choices[0].message.content}

# VULNERABLE: Stripe webhook without signature verification
@app.post("/api/webhooks/stripe")
async def stripe_webhook(request: Request):
    body = await request.body()
    # Missing: stripe.Webhook.construct_event(payload, sig_header, webhook_secret)
    # Allows forged events
    import json
    event = json.loads(body)
    print(f"Received Stripe event: {event.get('type')}")
    return {"received": True}

# VULNERABLE: SQL injection risk (simulated)
@app.get("/api/users/{user_id}")
async def get_user(user_id: str):
    # Simulated raw query with string interpolation
    query = f"SELECT * FROM users WHERE id = '{user_id}'"  # VULNERABLE
    return {"query": query, "user_id": user_id}

# VULNERABLE: Hardcoded secret in source
API_KEY = "sk_live_" + "abcdefghijklmnopqrstuvwxyz123456"  # VULNERABLE

@app.get("/api/config")
async def get_config():
    return {"api_key": API_KEY}

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
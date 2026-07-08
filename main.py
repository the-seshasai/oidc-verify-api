import os
from fastapi import FastAPI
from fastapi.responses import JSONResponse
from pydantic import BaseModel
import jwt
from jwt import InvalidTokenError

app = FastAPI()

ISSUER = "https://idp.exam.local"
AUDIENCE = "tds-6kvwk8z2.apps.exam.local"

_KEY_PATH = os.path.join(os.path.dirname(__file__), "public_key.pem")
with open(_KEY_PATH, "r") as f:
    PUBLIC_KEY = f.read()


class TokenRequest(BaseModel):
    token: str


@app.post("/verify")
async def verify(body: TokenRequest):
    try:
        payload = jwt.decode(
            body.token,
            PUBLIC_KEY,
            algorithms=["RS256"],
            issuer=ISSUER,
            audience=AUDIENCE,
            options={"require": ["exp", "iss", "aud"]},
        )
    except InvalidTokenError:
        return JSONResponse(status_code=401, content={"valid": False})
    except Exception:
        return JSONResponse(status_code=401, content={"valid": False})

    return {
        "valid": True,
        "email": payload.get("email"),
        "sub": payload.get("sub"),
        "aud": payload.get("aud"),
    }


@app.get("/")
async def root():
    return {"status": "ok"}
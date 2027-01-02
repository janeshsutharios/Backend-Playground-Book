# /// script
# requires-python = ">=3.11"
# dependencies = ["fastapi", "httpx", "PyJWT>=2.10,<3", "pwdlib[argon2]"]
# ///
"""Run with uv run tokens.py. No server or database setup required.

Local teaching example only. One demo account, one process, in-memory sessions.
The signing key and all sessions disappear on restart. In production use a
managed key and a shared store with atomic rotation and expired-session cleanup.
"""
import secrets
import time
from dataclasses import dataclass
from hashlib import sha256
from threading import Lock

import jwt
from fastapi import Depends, FastAPI, HTTPException, Response
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from fastapi.testclient import TestClient
from pwdlib import PasswordHash
from pydantic import BaseModel

app = FastAPI()
bearer = HTTPBearer()
key = secrets.token_bytes(32)
ACCESS_SECONDS = 4  # Deliberately short to watch expiration.
REFRESH_SECONDS = 7 * 24 * 60 * 60
passwords = PasswordHash.recommended()
demo_hash = passwords.hash("Pizza@123")  # Public test credentials only.


class Login(BaseModel):
    email: str
    password: str


class Refresh(BaseModel):
    refresh_token: str


@dataclass
class Session:
    user_id: str
    expires: float
    current: bytes | None = None


# Every refresh token in one login points to the same session, including used ones.
sessions: dict[bytes, Session] = {}
lock = Lock()


def issue_pair(session: Session):
    access = jwt.encode(
        {"sub": session.user_id, "role": "customer",
         "exp": int(time.time()) + ACCESS_SECONDS, "jti": secrets.token_hex(16)},
        key, algorithm="HS256",
    )
    refresh_token = secrets.token_urlsafe(32)
    # Store a digest of this random token. Passwords use Argon2 above.
    digest = sha256(refresh_token.encode()).digest()
    session.current = digest
    sessions[digest] = session  # Used tokens still point to this same object.
    return {"access_token": access, "refresh_token": refresh_token,
            "token_type": "bearer"}


@app.post("/auth/login")
def login(body: Login, response: Response):
    valid = passwords.verify(body.password, demo_hash)
    if body.email != "janesh@example.com" or not valid:
        raise HTTPException(401, "Invalid credentials")
    response.headers["Cache-Control"] = "no-store"
    with lock:
        return issue_pair(Session("101", time.time() + REFRESH_SECONDS))


@app.get("/orders")
def orders(auth: HTTPAuthorizationCredentials = Depends(bearer)):
    try:
        claims = jwt.decode(auth.credentials, key, algorithms=["HS256"],
                            options={"require": ["exp", "sub", "role"]})
    except jwt.ExpiredSignatureError:
        raise HTTPException(401, "access_expired", headers={"WWW-Authenticate": "Bearer"})
    except jwt.InvalidTokenError:
        raise HTTPException(401, "invalid_access", headers={"WWW-Authenticate": "Bearer"})
    return {"customer_id": claims["sub"], "orders": ["Pizza"]}


@app.post("/auth/refresh")
def refresh(body: Refresh, response: Response):
    digest = sha256(body.refresh_token.encode()).digest()
    response.headers["Cache-Control"] = "no-store"
    with lock:  # Check and replace together so only one request can use R1.
        session = sessions.get(digest)
        if (session is None or time.time() >= session.expires
                or session.current is None):
            raise HTTPException(401, "login_required")
        if digest != session.current:
            session.current = None  # Reuse of R1 invalidates R2 for this login.
            raise HTTPException(401, "refresh_reused")
        return issue_pair(session)  # A2 + R2. Original session expiry stays fixed.


# Client side. TestClient calls real FastAPI routes locally without opening a port.
def demo():
    with TestClient(app) as client:
        login_response = client.post("/auth/login", json={
            "email": "janesh@example.com", "password": "Pizza@123"
        })
        login_response.raise_for_status()
        tokens = login_response.json()
        print("Login -> A1 + R1")
        old_refresh = tokens["refresh_token"]  # Only retained for the reuse test.

        def fetch_orders():
            return client.get("/orders", headers={
                "Authorization": "Bearer " + tokens["access_token"]
            })

        def get_orders():
            result = fetch_orders()
            if result.status_code == 401 and result.json()["detail"] == "access_expired":
                print("A1 expired -> 401. Sending R1 to /auth/refresh")
                renewed = client.post("/auth/refresh", json={
                    "refresh_token": tokens["refresh_token"]
                })
                if renewed.status_code == 401:
                    tokens.clear()
                    raise RuntimeError("Please log in again")
                renewed.raise_for_status()
                tokens.update(renewed.json())  # Save BOTH replacement tokens.
                print("Saved A2 + R2. Retrying /orders once with A2")
                result = fetch_orders()
            result.raise_for_status()
            return result.json()

        print("Using A1:", get_orders())
        time.sleep(ACCESS_SECONDS + 1)
        print("After refresh:", get_orders())
        assert old_refresh != tokens["refresh_token"]

        # Deliberately reuse R1 to demonstrate revocation. Don't do this in a real client.
        for label, value, expected in [
            ("Reuse R1", old_refresh, "refresh_reused"),
            ("Try R2 after reuse", tokens["refresh_token"], "login_required"),
        ]:
            r = client.post("/auth/refresh", json={"refresh_token": value})
            assert r.status_code == 401 and r.json()["detail"] == expected
            print(label, "->", r.status_code, expected)
        status = fetch_orders().status_code
        print("Already-issued A2 still works until expiration:", status)
        assert status == 200


if __name__ == "__main__":
    demo()

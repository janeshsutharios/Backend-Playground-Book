# /// script
# requires-python = ">=3.11"
# dependencies = ["fastapi", "httpx", "PyJWT>=2.10,<3", "pwdlib[argon2]", "sqlalchemy>=2,<2.1"]
# ///
"""Run uv run permissions.py. Local, single-process exercise with synthetic users.

The test client sends sequential requests. Accounts, login sessions, keys and
the in-memory SQLite menu disappear on exit. Use shared transactional storage
and managed keys for a deployed service.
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
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import ForeignKey, create_engine, select
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column
from sqlalchemy.pool import StaticPool

app = FastAPI()
bearer = HTTPBearer(auto_error=False)
key = secrets.token_bytes(32)
passwords = PasswordHash.recommended()
guard = Lock()


class Credentials(BaseModel):
    model_config = ConfigDict(extra="forbid")
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=12, max_length=128)


@dataclass
class User:
    id: int
    role: str
    password_hash: str


# Only the exercise setup can create privileged accounts.
demo_password = secrets.token_urlsafe(24)
demo_hash = passwords.hash(demo_password)
accounts = {
    "pizza@example.test": User(101, "owner", demo_hash),
    "other@example.test": User(102, "owner", demo_hash),
    "driver@example.test": User(103, "driver", demo_hash),
}


@app.post("/auth/register", status_code=201)
def register(body: Credentials):
    hashed = passwords.hash(body.password)
    with guard:
        if body.email in accounts:
            raise HTTPException(409, "Account already exists")
        user = User(len(accounts) + 101, "customer", hashed)
        accounts[body.email] = user
    return {"id": user.id, "role": user.role}


class Refresh(BaseModel):
    refresh_token: str


@dataclass
class LoginSession:
    user: User
    expires: float
    current: bytes | None = None


sessions: dict[bytes, LoginSession] = {}


def issue_pair(session: LoginSession):
    access = jwt.encode(
        {"sub": str(session.user.id), "role": session.user.role,
         "exp": int(time.time()) + 900, "jti": secrets.token_hex(16)},
        key, algorithm="HS256",
    )
    token = secrets.token_urlsafe(32)
    session.current = sha256(token.encode()).digest()
    sessions[session.current] = session
    return {"access_token": access, "refresh_token": token}


@app.post("/auth/login")
def login(body: Credentials, response: Response):
    user = accounts.get(body.email)
    valid = passwords.verify(body.password, user.password_hash if user else demo_hash)
    if not user or not valid:
        raise HTTPException(401, "Invalid credentials")
    response.headers["Cache-Control"] = "no-store"
    with guard:
        return issue_pair(LoginSession(user, time.time() + 7 * 86400))


@app.post("/auth/refresh")
def refresh(body: Refresh, response: Response):
    digest = sha256(body.refresh_token.encode()).digest()
    response.headers["Cache-Control"] = "no-store"
    with guard:
        session = sessions.get(digest)
        if not session or not session.current or time.time() >= session.expires:
            raise HTTPException(401, "Login required")
        if session.current != digest:
            session.current = None
            raise HTTPException(401, "Refresh token reused")
        return issue_pair(session)


@app.post("/auth/logout", status_code=204)
def logout(body: Refresh):
    digest = sha256(body.refresh_token.encode()).digest()
    with guard:
        session = sessions.get(digest)
        if session:
            session.current = None
    return Response(status_code=204)


def get_current_user(auth: HTTPAuthorizationCredentials | None = Depends(bearer)):
    if auth:
        try:
            return jwt.decode(auth.credentials, key, algorithms=["HS256"],
                              options={"require": ["sub", "role", "exp"]})
        except jwt.InvalidTokenError:
            pass
    raise HTTPException(401, "Sign in", headers={"WWW-Authenticate": "Bearer"})


def require_role(*allowed_roles):
    def check_role(user=Depends(get_current_user)):
        if user["role"] not in allowed_roles:
            raise HTTPException(403, "Access denied")
        return user

    return check_role


@app.get("/cart")
def cart(user=Depends(require_role("customer"))):
    return {"customer_id": user["sub"], "items": []}


@app.get("/deliveries")
def deliveries(user=Depends(require_role("driver"))):
    return {"driver_id": user["sub"], "deliveries": []}


class Base(DeclarativeBase):
    pass


class Restaurant(Base):
    __tablename__ = "restaurants"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str]
    owner_id: Mapped[int]


class MenuItem(Base):
    __tablename__ = "menu_items"
    id: Mapped[int] = mapped_column(primary_key=True)
    restaurant_id: Mapped[int] = mapped_column(ForeignKey("restaurants.id"))
    name: Mapped[str]


class Dish(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=80)


engine = create_engine("sqlite://", poolclass=StaticPool,
                       connect_args={"check_same_thread": False})
Base.metadata.create_all(engine)
with Session(engine) as db:
    db.add_all([Restaurant(id=1, name="Pizza Hut", owner_id=101),
                Restaurant(id=2, name="Domino's", owner_id=102)])
    db.commit()


def get_db():
    with Session(engine) as db:
        yield db


@app.post("/restaurants/{restaurant_id}/menu", status_code=201)
def add_dish(restaurant_id: int, dish: Dish,
             user=Depends(require_role("owner")), db: Session = Depends(get_db)):
    shop = db.scalar(select(Restaurant).where(
        Restaurant.id == restaurant_id,
        Restaurant.owner_id == int(user["sub"]),
    ))
    if shop is None:
        raise HTTPException(404, "Restaurant not found")
    db.add(MenuItem(restaurant_id=shop.id, name=dish.name))
    db.commit()
    return {"restaurant": shop.name, "added": dish.name}


def demo():
    with TestClient(app) as client:
        def check(response, expected):
            print(response.request.method, response.request.url.path, response.status_code)
            assert response.status_code == expected

        def sign_in(email):
            r = client.post("/auth/login", json={"email": email, "password": demo_password})
            check(r, 200)
            return r.json()

        def header(pair):
            return {"Authorization": "Bearer " + pair["access_token"]}

        def token_body(pair):
            return {"refresh_token": pair["refresh_token"]}

        customer = {"email": "customer@example.test", "password": demo_password}
        check(client.post("/auth/register", json=customer), 201)
        first = sign_in(customer["email"])
        r = client.post("/auth/refresh", json=token_body(first))
        check(r, 200)
        second = r.json()
        assert first["refresh_token"] != second["refresh_token"]
        check(client.get("/cart", headers=header(second)), 200)
        driver = sign_in("driver@example.test")
        check(client.get("/deliveries", headers=header(driver)), 200)
        owner = sign_in("pizza@example.test")

        dish = {"name": "Margherita"}
        check(client.post("/restaurants/1/menu", json=dish), 401)
        check(client.post("/restaurants/1/menu", headers=header(second), json=dish), 403)
        check(client.post("/restaurants/1/menu", headers=header(owner), json=dish), 201)
        check(client.post("/restaurants/2/menu", headers=header(owner), json=dish), 404)
        with Session(engine) as db:
            assert db.scalars(select(MenuItem.restaurant_id)).all() == [1]
        print("Only Pizza Hut received the dish.")
        check(client.post("/auth/logout", json=token_body(second)), 204)
        check(client.post("/auth/refresh", json=token_body(second)), 401)
        # A2 remains valid until expiry because this API checks the JWT independently.
        check(client.get("/cart", headers=header(second)), 200)


if __name__ == "__main__":
    demo()

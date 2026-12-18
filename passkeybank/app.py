"""PasskeyBank: a deliberately configurable passkey banking application.

Every weakness is guarded by ``if "<ID>" in FLAGS`` so the secure and the
vulnerable code paths sit side by side and can be reviewed together.
Search this file for a check ID (e.g. ``"CL-02"``) to see its seeded defect.
"""
from __future__ import annotations

import functools
import hashlib
import hmac
import json
import os
import re
import secrets
from typing import Any

from flask import Flask, g, jsonify, make_response, render_template, request

from .clock import LabClock
from .db import Database, row_to_dict
from .flags import FLAGS as FLAG_DOCS
from .flags import parse_flags
from .webauthn_rp import (RPConfig, VerificationError, b64url_encode,
                          parse_client_data, verify_assertion, verify_registration)

COOKIE = "PBSESSION"
CHALLENGE_TTL = 120            # seconds (WebAuthn timeout)
REAUTH_WINDOW = 300            # CL-03: sensitive actions need auth in last 5 min
IDLE_TIMEOUT = 15 * 60         # SE-04
ABSOLUTE_TIMEOUT = 8 * 3600    # SE-04
RECOVERY_TTL = 15 * 60         # RC-01 (secure)
RECOVERY_TTL_WEAK = 7 * 86400  # RC-01 (vulnerable)
USERNAME_RE = re.compile(r"^[a-z0-9_.-]{3,32}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def create_app(flags: str | frozenset[str] | None = None, *, port: int = 8080,
               origin: str | None = None, rp_id: str = "localhost",
               db_path: str = ":memory:", lab_mode: bool = True,
               show_flags: bool = False) -> Flask:
    app = Flask(__name__)
    FLAGS = parse_flags(flags) if not isinstance(flags, frozenset) else flags
    origins = {origin or f"http://localhost:{port}", f"http://127.0.0.1:{port}"}
    if origin is None and port in (80, 443):
        origins.add("http://localhost")
    extra = os.environ.get("PASSKEYBANK_EXTRA_ORIGINS", "")
    origins.update(o.strip() for o in extra.split(",") if o.strip())
    cfg = RPConfig(rp_id=rp_id, rp_name="PasskeyBank", allowed_origins=tuple(sorted(origins)))
    db = Database(db_path)
    clock = LabClock()
    app.config.update(PASSKEYBANK_FLAGS=FLAGS, RP=cfg, DB=db, CLOCK=clock)
    server_secret = secrets.token_bytes(32)

    # ------------------------------------------------------------------ utils
    def now() -> float:
        return clock.now()

    def audit(event: str, **detail: Any) -> None:
        db.execute("INSERT INTO audit_log(at, event, detail) VALUES (?,?,?)",
                   (now(), event, json.dumps(detail, default=str)))

    def error(status: int, message: str, **extra: Any):
        body = {"error": message}
        body.update(extra)
        return jsonify(body), status

    def body() -> dict:
        data = request.get_json(silent=True)
        return data if isinstance(data, dict) else {}

    def new_challenge(kind: str, user_id: int | None = None, payload: dict | None = None) -> str:
        ch = b64url_encode(secrets.token_bytes(32))
        db.execute("INSERT INTO challenges(challenge, kind, sid, user_id, payload, created_at) "
                   "VALUES (?,?,?,?,?,?)",
                   (ch, kind, g.session["sid"], user_id, json.dumps(payload or {}), now()))
        return ch

    def client_challenge(credential: dict) -> str:
        try:
            cd, _ = parse_client_data((credential.get("response") or {}).get("clientDataJSON", ""))
            return str(cd.get("challenge", ""))
        except VerificationError:
            return ""

    def resolve_challenge(credential: dict, kind: str, *, session_bound: bool,
                          reusable: bool):
        """Find the server-side record for the challenge the client signed."""
        ch = client_challenge(credential)
        if session_bound:
            rec = db.one("SELECT * FROM challenges WHERE challenge=? AND kind=? AND sid=?",
                         (ch, kind, g.session["sid"] if g.session else ""))
        else:
            rec = db.one("SELECT * FROM challenges WHERE challenge=? AND kind=?", (ch, kind))
        if rec is None:
            raise VerificationError("challenge", "unknown challenge for this ceremony")
        if not reusable:
            if rec["used"]:
                raise VerificationError("challenge", "challenge already used")
            if now() - rec["created_at"] > CHALLENGE_TTL:
                raise VerificationError("challenge", "challenge expired")
        return rec

    def consume_challenge(rec, reusable: bool) -> None:
        if not reusable:
            db.execute("UPDATE challenges SET used=1 WHERE challenge=?", (rec["challenge"],))

    # --------------------------------------------------------------- sessions
    def load_session():
        g.session = None
        g.cookie_to_set = None
        g.clear_cookie = False
        sid = request.cookies.get(COOKIE)
        if not sid:
            return
        row = db.one("SELECT * FROM sessions WHERE sid=?", (sid,))
        if row is None or row["revoked"]:
            return
        if row["user_id"] is not None and "SE-04" not in FLAGS:
            t = now()
            if t - row["last_seen"] > IDLE_TIMEOUT or t - row["created_at"] > ABSOLUTE_TIMEOUT:
                db.execute("UPDATE sessions SET revoked=1 WHERE sid=?", (sid,))
                audit("session_timeout", sid=sid[:8])
                return
        db.execute("UPDATE sessions SET last_seen=? WHERE sid=?", (now(), sid))
        g.session = db.one("SELECT * FROM sessions WHERE sid=?", (sid,))

    def ensure_session():
        if g.session is None:
            sid = secrets.token_urlsafe(32)
            db.execute("INSERT INTO sessions(sid, created_at, last_seen) VALUES (?,?,?)",
                       (sid, now(), now()))
            g.session = db.one("SELECT * FROM sessions WHERE sid=?", (sid,))
            g.cookie_to_set = sid
        return g.session

    def establish_login(user_id: int, credential_id: str) -> None:
        """Turn the current (anonymous) session into an authenticated one."""
        ensure_session()
        old_sid = g.session["sid"]
        if "SE-01" in FLAGS:
            # VULNERABLE: keep the pre-login identifier (session fixation)
            db.execute("UPDATE sessions SET user_id=?, credential_id=?, auth_time=?, "
                       "created_at=?, last_seen=? WHERE sid=?",
                       (user_id, credential_id, now(), now(), now(), old_sid))
            g.session = db.one("SELECT * FROM sessions WHERE sid=?", (old_sid,))
            g.cookie_to_set = old_sid
            return
        db.execute("DELETE FROM sessions WHERE sid=? AND user_id IS NULL", (old_sid,))
        sid = secrets.token_urlsafe(32)
        db.execute("INSERT INTO sessions(sid, user_id, credential_id, created_at, last_seen, "
                   "auth_time) VALUES (?,?,?,?,?,?)",
                   (sid, user_id, credential_id, now(), now(), now()))
        g.session = db.one("SELECT * FROM sessions WHERE sid=?", (sid,))
        g.cookie_to_set = sid

    @app.before_request
    def _before():
        load_session()

    @app.after_request
    def _after(resp):
        if getattr(g, "cookie_to_set", None):
            if "SE-03" in FLAGS:
                # VULNERABLE: no Secure / HttpOnly / SameSite
                resp.set_cookie(COOKIE, g.cookie_to_set, path="/")
            else:
                resp.set_cookie(COOKIE, g.cookie_to_set, path="/", secure=True,
                                httponly=True, samesite="Lax")
        elif getattr(g, "clear_cookie", False):
            resp.delete_cookie(COOKIE, path="/")
        resp.headers.setdefault("Cache-Control", "no-store")
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        return resp

    def current_user():
        if g.session is None or g.session["user_id"] is None:
            return None
        return db.one("SELECT * FROM users WHERE id=?", (g.session["user_id"],))

    def login_required(fn):
        @functools.wraps(fn)
        def wrapper(*a, **kw):
            user = current_user()
            if user is None:
                return error(401, "authentication required")
            g.user = user
            return fn(*a, **kw)
        return wrapper

    def recent_auth_required(fn):
        @functools.wraps(fn)
        def wrapper(*a, **kw):
            if "CL-03" not in FLAGS:
                at = g.session["auth_time"] or 0
                if now() - at > REAUTH_WINDOW:
                    return error(401, "recent authentication required", code="reauth_required")
            return fn(*a, **kw)
        return wrapper

    # ---------------------------------------------------------------- helpers
    def user_public(u) -> dict:
        return {"id": u["id"], "username": u["username"], "email": u["email"],
                "display_name": u["display_name"], "role": u["role"]}

    def cred_public(c) -> dict:
        return {"id": c["id"], "name": c["name"], "created_at": c["created_at"],
                "last_used_at": c["last_used_at"], "backup_eligible": bool(c["backup_eligible"])}

    def account_public(a) -> dict:
        return {"id": a["id"], "number": a["number"], "label": a["label"],
                "balance": a["balance_cents"] / 100, "owner_id": a["user_id"]}

    def creation_options(challenge: str, user_handle: str, name: str, display: str,
                         exclude: list[str]) -> dict:
        return {"publicKey": {
            "challenge": challenge,
            "rp": {"id": cfg.rp_id, "name": cfg.rp_name},
            "user": {"id": user_handle, "name": name, "displayName": display},
            "pubKeyCredParams": [{"type": "public-key", "alg": -7},
                                 {"type": "public-key", "alg": -257},
                                 {"type": "public-key", "alg": -8}],
            "timeout": CHALLENGE_TTL * 1000,
            "attestation": "none",
            "authenticatorSelection": {"residentKey": "required", "requireResidentKey": True,
                                       "userVerification": cfg.user_verification},
            "excludeCredentials": [{"type": "public-key", "id": c} for c in exclude],
        }}

    def request_options(challenge: str, allow: list[str]) -> dict:
        return {"publicKey": {
            "challenge": challenge, "rpId": cfg.rp_id, "timeout": CHALLENGE_TTL * 1000,
            "userVerification": cfg.user_verification,
            "allowCredentials": [{"type": "public-key", "id": c} for c in allow],
        }}

    def fake_credential_ids(username: str) -> list[str]:
        """Deterministic decoy IDs so unknown usernames look like real ones."""
        mac = hmac.new(server_secret, username.encode(), hashlib.sha256).digest()
        return [b64url_encode(mac)]

    def store_credential(user_id: int, reg, name: str) -> tuple[bool, str]:
        existing = db.one("SELECT * FROM credentials WHERE id=?", (reg.credential_id,))
        if existing is not None and "PK-05" not in FLAGS:
            return False, "credential ID is already registered"
        if existing is not None:
            # VULNERABLE: overwrite whoever owned this credential ID before
            db.execute("UPDATE credentials SET user_id=?, public_key=?, alg=?, sign_count=?, "
                       "name=?, created_at=? WHERE id=?",
                       (user_id, reg.cose_key_bytes, reg.alg, reg.sign_count, name, now(),
                        reg.credential_id))
            audit("credential_overwritten", id=reg.credential_id[:10], prev_owner=existing["user_id"])
            return True, "overwritten"
        db.execute("INSERT INTO credentials(id, user_id, public_key, alg, sign_count, name, "
                   "backup_eligible, created_at) VALUES (?,?,?,?,?,?,?,?)",
                   (reg.credential_id, user_id, reg.cose_key_bytes, reg.alg, reg.sign_count,
                    name, int(reg.backup_eligible), now()))
        return True, "created"

    def revoke_sessions(user_id: int, *, except_sid: str | None = None) -> int:
        return db.execute_rowcount("UPDATE sessions SET revoked=1 WHERE user_id=? AND sid!=?",
                                   (user_id, except_sid or ""))

    # =================================================================== UI
    @app.get("/")
    def ui_index():
        return render_template("index.html", show_flags=show_flags, flags=sorted(FLAGS),
                               flag_docs=FLAG_DOCS)

    @app.get("/dashboard")
    def ui_dashboard():
        return render_template("dashboard.html", show_flags=show_flags, flags=sorted(FLAGS),
                               flag_docs=FLAG_DOCS)

    @app.get("/admin")
    def ui_admin():
        return render_template("admin.html", show_flags=show_flags, flags=sorted(FLAGS),
                               flag_docs=FLAG_DOCS)

    @app.get("/recover")
    def ui_recover():
        return render_template("recover.html", show_flags=show_flags, flags=sorted(FLAGS),
                               flag_docs=FLAG_DOCS)

    @app.get("/openapi.json")
    def openapi():
        path = os.path.join(os.path.dirname(__file__), "openapi.json")
        with open(path, encoding="utf-8") as fh:
            spec = json.load(fh)
        spec["servers"] = [{"url": request.host_url.rstrip("/")}]
        return jsonify(spec)

    # ============================================================= sign-up
    @app.post("/api/signup/options")
    def signup_options():
        data = body()
        username = str(data.get("username", "")).strip().lower()
        email = str(data.get("email", "")).strip().lower()
        display = str(data.get("display_name") or username)[:64]
        if not USERNAME_RE.match(username):
            return error(400, "username must be 3-32 chars of a-z 0-9 _ . -")
        if not EMAIL_RE.match(email):
            return error(400, "invalid e-mail address")
        if db.one("SELECT 1 FROM users WHERE username=? OR email=?", (username, email)):
            return error(409, "username or e-mail already registered")
        ensure_session()
        handle = b64url_encode(secrets.token_bytes(32))
        ch = new_challenge("signup", payload={"username": username, "email": email,
                                              "display_name": display, "user_handle": handle})
        return jsonify(creation_options(ch, handle, username, display, []))

    @app.post("/api/signup/verify")
    def signup_verify():
        credential = body().get("credential") or {}
        try:
            rec = resolve_challenge(credential, "signup", session_bound="PK-02" not in FLAGS,
                                    reusable="PK-01" in FLAGS)
            reg = verify_registration(cfg, FLAGS, credential, rec["challenge"])
        except VerificationError as exc:
            audit("signup_rejected", step=exc.step)
            return error(400, "registration rejected", step=exc.step, detail=exc.message)
        p = json.loads(rec["payload"])
        if db.one("SELECT 1 FROM users WHERE username=? OR email=?", (p["username"], p["email"])):
            return error(409, "username or e-mail already registered")
        consume_challenge(rec, "PK-01" in FLAGS)
        uid = db.execute("INSERT INTO users(username, email, display_name, user_handle, created_at) "
                         "VALUES (?,?,?,?,?)",
                         (p["username"], p["email"], p["display_name"], p["user_handle"], now()))
        ok, why = store_credential(uid, reg, "Passkey 1")
        if not ok:
            db.execute("DELETE FROM users WHERE id=?", (uid,))
            return error(400, "registration rejected", step="credentialId", detail=why)
        acct = db.execute("INSERT INTO accounts(user_id, number, label, balance_cents) VALUES (?,?,?,?)",
                          (uid, f"PB-{4000 + uid:06d}", "Everyday account", 100000))
        db.execute("INSERT INTO transactions(account_id, amount_cents, description, created_at) "
                   "VALUES (?,?,?,?)", (acct, 100000, "Opening deposit", now()))
        establish_login(uid, reg.credential_id)
        audit("signup", user=p["username"])
        u = db.one("SELECT * FROM users WHERE id=?", (uid,))
        return jsonify({"user": user_public(u), "credential_id": reg.credential_id}), 201

    # ============================================================== sign-in
    @app.post("/api/login/options")
    def login_options():
        username = str(body().get("username") or "").strip().lower()
        ensure_session()
        allow: list[str] = []
        if username:
            u = db.one("SELECT * FROM users WHERE username=?", (username,))
            if u is None:
                allow = fake_credential_ids(username)
            else:
                allow = [r["id"] for r in db.query("SELECT id FROM credentials WHERE user_id=?",
                                                   (u["id"],))]
        ch = new_challenge("auth", payload={"username": username})
        return jsonify(request_options(ch, allow))

    @app.post("/api/login/verify")
    def login_verify():
        data = body()
        credential = data.get("credential") or {}
        claimed = str(data.get("username") or "").strip().lower()
        cred = db.one("SELECT * FROM credentials WHERE id=?", (str(credential.get("id", "")),))
        if cred is None:
            return error(400, "sign-in rejected", step="credential", detail="unknown credential")
        owner = db.one("SELECT * FROM users WHERE id=?", (cred["user_id"],))
        user = owner
        if claimed and claimed != owner["username"]:
            if "PK-10" in FLAGS:
                # VULNERABLE: trust the username the client asked for
                user = db.one("SELECT * FROM users WHERE username=?", (claimed,)) or owner
            else:
                return error(400, "sign-in rejected", step="credentialOwner",
                             detail="credential does not belong to this account")
        uh = (credential.get("response") or {}).get("userHandle")
        if uh and uh != owner["user_handle"]:
            return error(400, "sign-in rejected", step="userHandle", detail="user handle mismatch")
        try:
            # Authentication challenges live in a global store keyed by value
            # (typical of SPA back-ends); single use + expiry is what protects them.
            rec = resolve_challenge(credential, "auth", session_bound=False,
                                    reusable="PK-06" in FLAGS)
            count, _ = verify_assertion(cfg, FLAGS, credential, rec["challenge"],
                                        cred["public_key"], cred["sign_count"])
        except VerificationError as exc:
            audit("login_rejected", step=exc.step)
            return error(400, "sign-in rejected", step=exc.step, detail=exc.message)
        if user["locked"]:
            return error(403, "account locked")
        consume_challenge(rec, "PK-06" in FLAGS)
        db.execute("UPDATE credentials SET sign_count=?, last_used_at=? WHERE id=?",
                   (count, now(), cred["id"]))
        establish_login(user["id"], cred["id"])
        audit("login", user=user["username"])
        return jsonify({"user": user_public(user)})

    @app.post("/api/logout")
    def logout():
        if g.session is not None and "SE-02" not in FLAGS:
            db.execute("UPDATE sessions SET revoked=1 WHERE sid=?", (g.session["sid"],))
        # VULNERABLE when SE-02: server-side session stays alive
        g.clear_cookie = True
        return jsonify({"status": "logged out"})

    # ======================================================== re-authenticate
    @app.post("/api/reauth/options")
    @login_required
    def reauth_options():
        allow = [r["id"] for r in db.query("SELECT id FROM credentials WHERE user_id=?",
                                           (g.user["id"],))]
        ch = new_challenge("reauth", user_id=g.user["id"])
        return jsonify(request_options(ch, allow))

    @app.post("/api/reauth/verify")
    @login_required
    def reauth_verify():
        credential = body().get("credential") or {}
        cred = db.one("SELECT * FROM credentials WHERE id=? AND user_id=?",
                      (str(credential.get("id", "")), g.user["id"]))
        if cred is None:
            return error(400, "re-authentication rejected", step="credential")
        try:
            rec = resolve_challenge(credential, "reauth", session_bound=True, reusable=False)
            count, _ = verify_assertion(cfg, frozenset(), credential, rec["challenge"],
                                        cred["public_key"], cred["sign_count"])
        except VerificationError as exc:
            return error(400, "re-authentication rejected", step=exc.step, detail=exc.message)
        consume_challenge(rec, False)
        db.execute("UPDATE credentials SET sign_count=?, last_used_at=? WHERE id=?",
                   (count, now(), cred["id"]))
        db.execute("UPDATE sessions SET auth_time=? WHERE sid=?", (now(), g.session["sid"]))
        return jsonify({"status": "re-authenticated"})

    # ========================================================== credentials
    @app.get("/api/credentials")
    @login_required
    def list_credentials():
        rows = db.query("SELECT * FROM credentials WHERE user_id=? ORDER BY created_at",
                        (g.user["id"],))
        return jsonify({"credentials": [cred_public(r) for r in rows]})

    @app.post("/api/credentials/options")
    @login_required
    @recent_auth_required
    def add_credential_options():
        exclude = [r["id"] for r in db.query("SELECT id FROM credentials WHERE user_id=?",
                                             (g.user["id"],))]
        ch = new_challenge("add", user_id=g.user["id"])
        return jsonify(creation_options(ch, g.user["user_handle"], g.user["username"],
                                        g.user["display_name"], exclude))

    @app.post("/api/credentials/verify")
    @login_required
    @recent_auth_required
    def add_credential_verify():
        data = body()
        credential = data.get("credential") or {}
        target_id = g.user["id"]
        if "CL-01" in FLAGS and data.get("user_id") is not None:
            # VULNERABLE: client decides whose account receives the passkey
            try:
                target_id = int(data["user_id"])
            except (TypeError, ValueError):
                return error(400, "bad user_id")
            if db.one("SELECT 1 FROM users WHERE id=?", (target_id,)) is None:
                return error(404, "user not found")
        try:
            rec = resolve_challenge(credential, "add", session_bound="PK-02" not in FLAGS,
                                    reusable="PK-01" in FLAGS)
            reg = verify_registration(cfg, FLAGS, credential, rec["challenge"])
        except VerificationError as exc:
            return error(400, "registration rejected", step=exc.step, detail=exc.message)
        n = db.one("SELECT COUNT(*) c FROM credentials WHERE user_id=?", (target_id,))["c"]
        name = str(data.get("name") or f"Passkey {n + 1}")[:40]
        ok, why = store_credential(target_id, reg, name)
        if not ok:
            return error(400, "registration rejected", step="credentialId", detail=why)
        consume_challenge(rec, "PK-01" in FLAGS)
        audit("credential_added", user=target_id)
        c = db.one("SELECT * FROM credentials WHERE id=?", (reg.credential_id,))
        return jsonify({"credential": cred_public(c)}), 201

    def find_credential_for_change(cred_id: str):
        if "CL-02" in FLAGS:
            # VULNERABLE: no ownership condition
            return db.one("SELECT * FROM credentials WHERE id=?", (cred_id,))
        return db.one("SELECT * FROM credentials WHERE id=? AND user_id=?", (cred_id, g.user["id"]))

    @app.patch("/api/credentials/<cred_id>")
    @login_required
    def rename_credential(cred_id):
        c = find_credential_for_change(cred_id)
        if c is None:
            return error(404, "credential not found")
        name = str(body().get("name") or "").strip()[:40]
        if not name:
            return error(400, "name required")
        db.execute("UPDATE credentials SET name=? WHERE id=?", (name, c["id"]))
        return jsonify({"credential": cred_public(db.one("SELECT * FROM credentials WHERE id=?",
                                                         (c["id"],)))})

    @app.delete("/api/credentials/<cred_id>")
    @login_required
    @recent_auth_required
    def delete_credential(cred_id):
        c = find_credential_for_change(cred_id)
        if c is None:
            return error(404, "credential not found")
        remaining = db.one("SELECT COUNT(*) c FROM credentials WHERE user_id=?", (c["user_id"],))["c"]
        if remaining <= 1 and "CL-04" not in FLAGS:
            return error(409, "cannot remove your last passkey; add another one first")
        db.execute("DELETE FROM credentials WHERE id=?", (c["id"],))
        if "CL-05" not in FLAGS:
            db.execute("UPDATE sessions SET revoked=1 WHERE credential_id=?", (c["id"],))
        audit("credential_deleted", id=c["id"][:10], by=g.user["id"])
        return "", 204

    # ============================================================ profile
    @app.get("/api/me")
    @login_required
    def me():
        return jsonify({"user": user_public(g.user)})

    @app.patch("/api/me")
    @login_required
    def update_me():
        data = body()
        allowed = {"display_name", "email"}
        if "AZ-04" in FLAGS:
            allowed = allowed | {"role"}   # VULNERABLE: mass assignment
        for field in allowed & set(data):
            value = str(data[field])[:64]
            if field == "email" and not EMAIL_RE.match(value):
                return error(400, "invalid e-mail address")
            db.execute(f"UPDATE users SET {field}=? WHERE id=?", (value, g.user["id"]))
        u = db.one("SELECT * FROM users WHERE id=?", (g.user["id"],))
        return jsonify({"user": user_public(u)})

    # =========================================================== accounts
    @app.get("/api/accounts")
    @login_required
    def list_accounts():
        rows = db.query("SELECT * FROM accounts WHERE user_id=?", (g.user["id"],))
        return jsonify({"accounts": [account_public(a) for a in rows]})

    @app.get("/api/accounts/<int:acct_id>")
    @login_required
    def get_account(acct_id):
        if "AZ-01" in FLAGS:
            a = db.one("SELECT * FROM accounts WHERE id=?", (acct_id,))  # VULNERABLE: BOLA
        else:
            a = db.one("SELECT * FROM accounts WHERE id=? AND user_id=?", (acct_id, g.user["id"]))
        if a is None:
            return error(404, "account not found")
        return jsonify({"account": account_public(a)})

    @app.get("/api/accounts/<int:acct_id>/transactions")
    def account_transactions(acct_id):
        user = current_user()
        if user is None and "AZ-03" not in FLAGS:
            return error(401, "authentication required")
        a = db.one("SELECT * FROM accounts WHERE id=?", (acct_id,))
        # VULNERABLE when AZ-03: the owner check only runs for logged-in callers
        if a is None or (user is not None and a["user_id"] != user["id"]):
            return error(404, "account not found")
        rows = db.query("SELECT * FROM transactions WHERE account_id=? ORDER BY id", (acct_id,))
        return jsonify({"account_id": acct_id, "transactions": [
            {"id": r["id"], "amount": r["amount_cents"] / 100, "description": r["description"]}
            for r in rows]})

    @app.post("/api/transfers")
    @login_required
    def create_transfer():
        data = body()
        try:
            src, dst = int(data.get("from_account")), int(data.get("to_account"))
            cents = int(round(float(data.get("amount")) * 100))
        except (TypeError, ValueError):
            return error(400, "from_account, to_account and amount are required")
        a = db.one("SELECT * FROM accounts WHERE id=? AND user_id=?", (src, g.user["id"]))
        b = db.one("SELECT * FROM accounts WHERE id=?", (dst,))
        if a is None or b is None:
            return error(404, "account not found")
        if cents <= 0 or cents > a["balance_cents"]:
            return error(400, "invalid amount")
        db.execute("UPDATE accounts SET balance_cents=balance_cents-? WHERE id=?", (cents, src))
        db.execute("UPDATE accounts SET balance_cents=balance_cents+? WHERE id=?", (cents, dst))
        db.execute("INSERT INTO transactions(account_id, amount_cents, description, created_at) "
                   "VALUES (?,?,?,?)", (src, -cents, f"Transfer to {b['number']}", now()))
        db.execute("INSERT INTO transactions(account_id, amount_cents, description, created_at) "
                   "VALUES (?,?,?,?)", (dst, cents, f"Transfer from {a['number']}", now()))
        return jsonify({"status": "completed"}), 201

    # ============================================================== admin
    def admin_required(fn):
        @functools.wraps(fn)
        def wrapper(*a, **kw):
            if "AZ-02" not in FLAGS and g.user["role"] != "admin":
                return error(403, "administrator role required")
            return fn(*a, **kw)
        return wrapper

    @app.get("/api/admin/users")
    @login_required
    @admin_required
    def admin_users():
        rows = db.query("SELECT u.*, (SELECT COUNT(*) FROM credentials c WHERE c.user_id=u.id) n "
                        "FROM users u ORDER BY u.id")
        return jsonify({"users": [dict(user_public(r), locked=bool(r["locked"]),
                                       credential_count=r["n"]) for r in rows]})

    @app.post("/api/admin/users/<int:uid>/lock")
    @login_required
    @admin_required
    def admin_lock(uid):
        locked = bool(body().get("locked", True))
        if db.execute_rowcount("UPDATE users SET locked=? WHERE id=?", (int(locked), uid)) == 0:
            return error(404, "user not found")
        if locked:
            revoke_sessions(uid)
        return jsonify({"status": "locked" if locked else "unlocked"})

    # =========================================================== recovery
    def make_recovery_token(user_id: int) -> str:
        if "RC-01" in FLAGS:
            # VULNERABLE: guessable (user id + coarse clock)
            return f"{user_id:04d}{int(now()) % 1_000_000:06d}"
        return secrets.token_urlsafe(32)

    def valid_recovery_token(token: str):
        rec = db.one("SELECT * FROM recovery_tokens WHERE token=?", (token,))
        if rec is None:
            return None, "invalid recovery token"
        ttl = RECOVERY_TTL_WEAK if "RC-01" in FLAGS else RECOVERY_TTL
        if now() - rec["created_at"] > ttl:
            return None, "recovery token expired"
        if rec["used"] and "RC-02" not in FLAGS:
            return None, "recovery token already used"
        return rec, ""

    @app.post("/api/recovery/start")
    def recovery_start():
        email = str(body().get("email", "")).strip().lower()
        u = db.one("SELECT * FROM users WHERE email=?", (email,))
        if u is not None:
            token = make_recovery_token(u["id"])
            db.execute("INSERT OR REPLACE INTO recovery_tokens(token, user_id, created_at, used) "
                       "VALUES (?,?,?,0)", (token, u["id"], now()))
            db.execute("INSERT INTO mailbox(recipient, subject, body, token, created_at) "
                       "VALUES (?,?,?,?,?)",
                       (email, "Recover your PasskeyBank account",
                        f"Open /recover?token={token} to register a new passkey.", token, now()))
        if "RC-03" in FLAGS:
            # VULNERABLE: response reveals whether the account exists
            if u is None:
                return error(404, "no account is registered with that e-mail address")
            return jsonify({"message": f"recovery e-mail sent to {email}"}), 202
        return jsonify({"message": "If an account exists for that address, "
                                   "we have sent a recovery link."}), 202

    @app.post("/api/recovery/options")
    def recovery_options():
        token = str(body().get("token", ""))
        rec, why = valid_recovery_token(token)
        if rec is None:
            return error(400, why)
        u = db.one("SELECT * FROM users WHERE id=?", (rec["user_id"],))
        ensure_session()
        exclude = [r["id"] for r in db.query("SELECT id FROM credentials WHERE user_id=?", (u["id"],))]
        ch = new_challenge("recovery", user_id=u["id"], payload={"token": token})
        return jsonify(creation_options(ch, u["user_handle"], u["username"], u["display_name"],
                                        exclude))

    @app.post("/api/recovery/verify")
    def recovery_verify():
        data = body()
        token = str(data.get("token", ""))
        credential = data.get("credential") or {}
        rec, why = valid_recovery_token(token)
        if rec is None:
            return error(400, why)
        target = db.one("SELECT * FROM users WHERE id=?", (rec["user_id"],))
        if "RC-04" in FLAGS and data.get("username"):
            # VULNERABLE: the token is not bound to the account being recovered
            target = db.one("SELECT * FROM users WHERE username=?",
                            (str(data["username"]).lower(),)) or target
        try:
            ch = resolve_challenge(credential, "recovery", session_bound=True, reusable=False)
            if json.loads(ch["payload"]).get("token") != token:
                raise VerificationError("challenge", "challenge issued for another token")
            reg = verify_registration(cfg, FLAGS, credential, ch["challenge"])
        except VerificationError as exc:
            return error(400, "recovery rejected", step=exc.step, detail=exc.message)
        ok, why = store_credential(target["id"], reg, "Recovery passkey")
        if not ok:
            return error(400, "recovery rejected", step="credentialId", detail=why)
        consume_challenge(ch, False)
        if "RC-02" not in FLAGS:
            db.execute("UPDATE recovery_tokens SET used=1 WHERE token=?", (token,))
        if "RC-04" not in FLAGS:
            revoked = revoke_sessions(target["id"])
            audit("recovery_revoked_sessions", user=target["id"], count=revoked)
        establish_login(target["id"], reg.credential_id)
        audit("recovery", user=target["username"])
        return jsonify({"user": user_public(target), "credential_id": reg.credential_id}), 201

    # ================================================================ lab
    if lab_mode:
        @app.get("/_lab/health")
        def lab_health():
            return jsonify({"status": "ok", "app": "PasskeyBank", "rp_id": cfg.rp_id})

        @app.post("/_lab/reset")
        def lab_reset():
            db.reset()
            clock.reset()
            return jsonify({"status": "reset"})

        @app.get("/_lab/clock")
        def lab_clock():
            return jsonify({"now": clock.now(), "offset": clock.offset})

        @app.post("/_lab/clock/advance")
        def lab_clock_advance():
            seconds = float(body().get("seconds", 0))
            return jsonify({"offset": clock.advance(seconds), "now": clock.now()})

        @app.get("/_lab/mailbox")
        def lab_mailbox():
            to = str(request.args.get("to", "")).lower()
            rows = db.query("SELECT * FROM mailbox WHERE recipient=? ORDER BY id", (to,))
            return jsonify({"messages": [row_to_dict(r) for r in rows]})

        @app.post("/_lab/promote")
        def lab_promote():
            data = body()
            n = db.execute_rowcount("UPDATE users SET role=? WHERE username=?",
                                    (str(data.get("role", "admin")), str(data.get("username", ""))))
            return jsonify({"updated": n})

    @app.errorhandler(404)
    def not_found(_e):
        if request.path.startswith("/api/"):
            return error(404, "not found")
        return make_response("Not found", 404)

    @app.errorhandler(405)
    def not_allowed(_e):
        return error(405, "method not allowed")

    return app

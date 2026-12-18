"""NotesVault - an independent passkey application for the transfer study (RQ4).

Written the way many tutorials do it: the WebAuthn ceremony is delegated to
the mainstream **py_webauthn** library (Duo Labs), and state lives in
Flask's default *signed-cookie* session. It has a different API shape from
PasskeyBank, no admin area, no recovery and no lab hooks (no reset, no
clock, no mailbox) - so PAWS must adapt via its target profile and must
report the checks it cannot run as N/A.

It contains NO deliberately seeded flags. Anything PAWS reports here is a
candidate finding to be confirmed manually (proposal §8.2).
"""
from __future__ import annotations

import base64
import json
import os
import secrets
import sqlite3
import threading

from flask import Flask, jsonify, render_template, request, session
from webauthn import (generate_authentication_options, generate_registration_options,
                      options_to_json, verify_authentication_response,
                      verify_registration_response)
from webauthn.helpers.structs import (AuthenticatorSelectionCriteria,
                                      PublicKeyCredentialDescriptor, ResidentKeyRequirement,
                                      UserVerificationRequirement)


def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def unb64u(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def create_app(port: int = 8090) -> Flask:
    app = Flask(__name__)
    app.secret_key = secrets.token_bytes(32)
    app.config["SESSION_COOKIE_NAME"] = "nv_session"
    rp_id, origin = "localhost", f"http://localhost:{port}"
    lock = threading.Lock()
    db = sqlite3.connect(":memory:", check_same_thread=False)
    db.row_factory = sqlite3.Row
    db.executescript("""
        CREATE TABLE users(id INTEGER PRIMARY KEY, email TEXT UNIQUE, name TEXT, handle BLOB);
        CREATE TABLE creds(id TEXT PRIMARY KEY, user_id INT, pk BLOB, count INT, label TEXT);
        CREATE TABLE notes(id INTEGER PRIMARY KEY, user_id INT, title TEXT, body TEXT);
    """)

    def q(sql, args=()):
        with lock:
            cur = db.execute(sql, args)
            db.commit()
            return cur

    def uid():
        return session.get("uid")

    def need_login():
        return (jsonify({"error": "login required"}), 401) if uid() is None else None

    @app.get("/")
    def home():
        return render_template("index.html")

    @app.get("/healthz")
    def health():
        return jsonify({"ok": True})

    # ---------------------------------------------------------- registration
    @app.post("/auth/register/begin")
    def register_begin():
        d = request.get_json(force=True)
        email, name = str(d.get("email", "")).lower(), str(d.get("name") or d.get("email", ""))
        if not email or q("SELECT 1 FROM users WHERE email=?", (email,)).fetchone():
            return jsonify({"error": "email unavailable"}), 409
        handle = secrets.token_bytes(16)
        opts = generate_registration_options(
            rp_id=rp_id, rp_name="NotesVault", user_name=email, user_id=handle,
            user_display_name=name,
            authenticator_selection=AuthenticatorSelectionCriteria(
                resident_key=ResidentKeyRequirement.REQUIRED,
                user_verification=UserVerificationRequirement.REQUIRED))
        session["reg"] = {"challenge": b64u(opts.challenge), "email": email, "name": name,
                          "handle": b64u(handle)}
        return app.response_class(options_to_json(opts), mimetype="application/json")

    @app.post("/auth/register/complete")
    def register_complete():
        reg = session.pop("reg", None)
        if not reg:
            return jsonify({"error": "no registration in progress"}), 400
        try:
            v = verify_registration_response(credential=request.get_data(as_text=True),
                                             expected_challenge=unb64u(reg["challenge"]),
                                             expected_rp_id=rp_id, expected_origin=origin,
                                             require_user_verification=True)
        except Exception as exc:  # noqa: BLE001
            return jsonify({"error": f"registration failed: {exc}"}), 400
        cid = b64u(v.credential_id)
        if q("SELECT 1 FROM creds WHERE id=?", (cid,)).fetchone():
            return jsonify({"error": "credential already registered"}), 400
        user = q("INSERT INTO users(email, name, handle) VALUES (?,?,?)",
                 (reg["email"], reg["name"], unb64u(reg["handle"]))).lastrowid
        q("INSERT INTO creds VALUES (?,?,?,?,?)", (cid, user, v.credential_public_key, v.sign_count, "Passkey"))
        q("INSERT INTO notes(user_id, title, body) VALUES (?,?,?)", (user, "Welcome", "My first note"))
        session["uid"], session["cred"] = user, cid
        return jsonify({"id": user, "email": reg["email"]}), 201

    # ------------------------------------------------------- authentication
    @app.post("/auth/login/begin")
    def login_begin():
        d = request.get_json(silent=True) or {}
        allow = []
        if d.get("email"):
            u = q("SELECT id FROM users WHERE email=?", (str(d["email"]).lower(),)).fetchone()
            if u:
                allow = [PublicKeyCredentialDescriptor(id=unb64u(r["id"]))
                         for r in q("SELECT id FROM creds WHERE user_id=?", (u["id"],))]
        opts = generate_authentication_options(rp_id=rp_id, allow_credentials=allow,
                                               user_verification=UserVerificationRequirement.REQUIRED)
        session["auth"] = b64u(opts.challenge)
        return app.response_class(options_to_json(opts), mimetype="application/json")

    @app.post("/auth/login/complete")
    def login_complete():
        challenge = session.pop("auth", None)
        if not challenge:
            return jsonify({"error": "no login in progress"}), 400
        body = request.get_json(force=True)
        c = q("SELECT * FROM creds WHERE id=?", (body.get("id", ""),)).fetchone()
        if c is None:
            return jsonify({"error": "unknown credential"}), 400
        try:
            v = verify_authentication_response(credential=json.dumps(body),
                                               expected_challenge=unb64u(challenge),
                                               expected_rp_id=rp_id, expected_origin=origin,
                                               credential_public_key=c["pk"],
                                               credential_current_sign_count=c["count"],
                                               require_user_verification=True)
        except Exception as exc:  # noqa: BLE001
            return jsonify({"error": f"login failed: {exc}"}), 400
        q("UPDATE creds SET count=? WHERE id=?", (v.new_sign_count, c["id"]))
        session["uid"], session["cred"] = c["user_id"], c["id"]
        return jsonify({"id": c["user_id"]})

    @app.post("/auth/logout")
    def logout():
        session.clear()
        return jsonify({"ok": True})

    # ------------------------------------------------------------- account
    @app.get("/me")
    def me():
        if (r := need_login()):
            return r
        u = q("SELECT * FROM users WHERE id=?", (uid(),)).fetchone()
        return jsonify({"id": u["id"], "email": u["email"], "name": u["name"]})

    @app.get("/passkeys")
    def passkeys():
        if (r := need_login()):
            return r
        rows = q("SELECT id, label FROM creds WHERE user_id=?", (uid(),)).fetchall()
        return jsonify({"passkeys": [{"credentialId": r["id"], "label": r["label"]} for r in rows]})

    @app.post("/passkeys/add/begin")
    def add_begin():
        if (r := need_login()):
            return r
        u = q("SELECT * FROM users WHERE id=?", (uid(),)).fetchone()
        exclude = [PublicKeyCredentialDescriptor(id=unb64u(r["id"]))
                   for r in q("SELECT id FROM creds WHERE user_id=?", (uid(),))]
        opts = generate_registration_options(
            rp_id=rp_id, rp_name="NotesVault", user_name=u["email"], user_id=u["handle"],
            exclude_credentials=exclude,
            authenticator_selection=AuthenticatorSelectionCriteria(
                resident_key=ResidentKeyRequirement.REQUIRED,
                user_verification=UserVerificationRequirement.REQUIRED))
        session["add"] = b64u(opts.challenge)
        return app.response_class(options_to_json(opts), mimetype="application/json")

    @app.post("/passkeys/add/complete")
    def add_complete():
        if (r := need_login()):
            return r
        challenge = session.pop("add", None)
        if not challenge:
            return jsonify({"error": "no ceremony in progress"}), 400
        try:
            v = verify_registration_response(credential=request.get_data(as_text=True),
                                             expected_challenge=unb64u(challenge),
                                             expected_rp_id=rp_id, expected_origin=origin,
                                             require_user_verification=True)
        except Exception as exc:  # noqa: BLE001
            return jsonify({"error": f"registration failed: {exc}"}), 400
        cid = b64u(v.credential_id)
        if q("SELECT 1 FROM creds WHERE id=?", (cid,)).fetchone():
            return jsonify({"error": "credential already registered"}), 400
        q("INSERT INTO creds VALUES (?,?,?,?,?)", (cid, uid(), v.credential_public_key, v.sign_count, "Passkey"))
        return jsonify({"credentialId": cid}), 201

    @app.delete("/passkeys/<cid>")
    def delete_passkey(cid):
        if (r := need_login()):
            return r
        n = q("DELETE FROM creds WHERE id=? AND user_id=?", (cid, uid())).rowcount
        return ("", 204) if n else (jsonify({"error": "not found"}), 404)

    # --------------------------------------------------------------- notes
    @app.get("/notes")
    def notes():
        if (r := need_login()):
            return r
        rows = q("SELECT * FROM notes WHERE user_id=?", (uid(),)).fetchall()
        return jsonify({"notes": [dict(r) for r in rows]})

    @app.get("/notes/<int:nid>")
    def note(nid):
        if (r := need_login()):
            return r
        n = q("SELECT * FROM notes WHERE id=? AND user_id=?", (nid, uid())).fetchone()
        return (jsonify({"note": dict(n)}), 200) if n else (jsonify({"error": "not found"}), 404)

    return app


def main() -> None:
    import argparse
    import logging
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=int(os.environ.get("NOTESVAULT_PORT", 8090)))
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--quiet", action="store_true")
    a, _ = ap.parse_known_args()
    if a.quiet:
        logging.getLogger("werkzeug").setLevel(logging.ERROR)
    print(f"NotesVault on http://localhost:{a.port}")
    create_app(a.port).run(host=a.host, port=a.port, threaded=True)


if __name__ == "__main__":
    main()

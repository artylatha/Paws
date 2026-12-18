"""Browser-mode harness: Playwright + Chrome's virtual authenticator.

The WebAuthn specification (§11) defines a WebDriver "virtual authenticator"
for automated testing; Chromium exposes the same model over the DevTools
protocol (``WebAuthn.addVirtualAuthenticator``). PAWS gives every persona
*device* its own browser context with its own virtual authenticator, drives
the target's real front end (sign-up, sign-in, add passkey, recovery), and
records each API exchange as evidence.

After a ceremony the context's session cookie is exported into PAWS' HTTP
session for that persona, so the follow-up probes and oracles are shared
with protocol mode. Browser mode cannot forge non-conforming ceremonies:
those steps raise :class:`HarnessUnsupported`, which the ablation study
uses to quantify the value of protocol mode.
"""
from __future__ import annotations

import json
import time
from dataclasses import dataclass
from typing import Any

from ..http import Exchange, Response, parse_set_cookie
from ..harness import CeremonyFailed, HarnessUnsupported
from .soft import CONFORMING

AUTH_OPTIONS = {"protocol": "ctap2", "transport": "internal", "hasResidentKey": True,
                "hasUserVerification": True, "isUserVerified": True,
                "automaticPresenceSimulation": True}


@dataclass
class BrowserCredential:
    id: str
    owner: str
    device: str
    label: str = "passkey"


class _Headers(dict):
    def get_list(self, key):
        v = self.get(key.lower())
        return v if isinstance(v, list) else ([v] if v else [])


class _Device:
    def __init__(self, harness: "BrowserHarness", name: str) -> None:
        self.name = name
        self.context = harness.browser.new_context(base_url=harness.base_url)
        self.page = self.context.new_page()
        self.page.set_default_timeout(harness.timeout_ms)
        self.cdp = self.context.new_cdp_session(self.page)
        self.cdp.send("WebAuthn.enable")
        self.authenticator = self.cdp.send("WebAuthn.addVirtualAuthenticator",
                                           {"options": AUTH_OPTIONS})["authenticatorId"]
        self.captured: list[dict] = []
        self.context.route("**/api/**", self._capture)

    def _capture(self, route, request) -> None:
        t0 = time.perf_counter()
        try:
            resp = route.fetch()
            body = resp.body()
        except Exception:  # noqa: BLE001 - context closing between checks
            try:
                route.abort()
            except Exception:  # noqa: BLE001
                pass
            return
        try:
            data: Any = json.loads(body) if body else None
        except ValueError:
            data = body[:500].decode(errors="replace")
        try:
            req = json.loads(request.post_data) if request.post_data else None
        except ValueError:
            req = request.post_data
        self.captured.append({"method": request.method, "url": request.url, "request": req,
                              "status": resp.status, "data": data,
                              "set_cookie": [h["value"] for h in resp.headers_array
                                             if h["name"].lower() == "set-cookie"],
                              "ms": (time.perf_counter() - t0) * 1000})
        route.fulfill(response=resp, body=body)


class BrowserHarness:
    mode = "browser"
    supports_mutation = False

    def __init__(self, adapter, profile: dict, *, headed: bool = False,
                 timeout_ms: int = 10000) -> None:
        from playwright.sync_api import sync_playwright
        self.adapter = adapter
        self.profile = profile
        self.base_url = profile["base_url"].rstrip("/")
        self.paths = profile.get("browser", {})
        self.timeout_ms = timeout_ms
        self._pw = sync_playwright().start()
        self.browser = self._pw.chromium.launch(headless=not headed,
                                                slow_mo=250 if headed else 0)
        self.devices: dict[str, _Device] = {}

    # ---------------------------------------------------------------- helpers
    def _device(self, persona: str, device: str) -> _Device:
        key = f"{persona}/{device}"
        if key not in self.devices:
            self.devices[key] = _Device(self, key)
        return self.devices[key]

    def _import(self, dev: _Device, sess) -> None:
        dev.context.clear_cookies()
        if sess.cookies:
            dev.context.add_cookies([{"name": k, "value": v, "url": self.base_url}
                                     for k, v in sess.cookies.items()])

    def _export(self, dev: _Device, sess) -> None:
        sess.cookies = {c["name"]: c["value"] for c in dev.context.cookies(self.base_url)}

    def _wait_for(self, dev: _Device, fragment: str, start: int, *, fail_fragment: str | None = None):
        deadline = time.time() + self.timeout_ms / 1000
        while time.time() < deadline:
            for c in dev.captured[start:]:
                if fragment in c["url"]:
                    return c
                if fail_fragment and fail_fragment in c["url"] and c["status"] >= 400:
                    return c
            dev.page.wait_for_timeout(50)
        msg = dev.page.locator(".msg.bad").all_inner_texts() if dev.page else []
        raise HarnessUnsupported(f"browser ceremony did not reach {fragment} "
                                 f"(UI says: {' / '.join(m for m in msg if m) or 'nothing'})")

    def _as_response(self, cap: dict, sess, step: str) -> Response:
        """Turn a captured browser exchange into PAWS evidence + Response."""
        cookies = [sc for sc in (parse_set_cookie(h) for h in cap["set_cookie"]) if sc]
        sess.history.extend(cookies)
        path = cap["url"].replace(self.base_url, "")
        ex = Exchange(step=f"[browser] {step}", actor=sess.actor, session_label=sess.label,
                      method=cap["method"], path=path, request_body=cap["request"],
                      status=cap["status"], response_body=cap["data"],
                      set_cookies=cap["set_cookie"], elapsed_ms=cap["ms"])
        self.adapter.t.evidence.add(ex)
        headers = _Headers({"set-cookie": cap["set_cookie"]})
        return Response(cap["status"], cap["data"], headers, cookies, ex)

    def _goto(self, dev: _Device, path: str) -> None:
        # WebAuthn only runs in the focused document; with one page per
        # persona-device, the page about to perform a ceremony must be in front.
        dev.page.bring_to_front()
        dev.page.goto(self.base_url + path)

    # ------------------------------------------------------- not supported
    def require_mutation(self) -> None:
        raise HarnessUnsupported("browser mode cannot produce non-conforming ceremonies")

    def make_credential(self, *a, **kw):
        raise HarnessUnsupported("browser mode cannot hand-craft attestation responses")

    def get_assertion(self, *a, **kw):
        raise HarnessUnsupported("browser mode cannot hand-craft assertion responses")

    # ------------------------------------------------------------ lifecycle
    def create_account(self, world, p) -> None:
        dev = self._device(p.name, "device-1")
        s = world.new_session(p.name, "main")
        self._import(dev, s)
        self._goto(dev, self.paths.get("signup_path", "/"))
        dev.page.fill("#su-username", p.username)
        dev.page.fill("#su-email", p.email)
        dev.page.fill("#su-display", p.display_name)
        start = len(dev.captured)
        dev.page.click("#su-btn")
        cap = self._wait_for(dev, "/api/signup/verify", start, fail_fragment="/api/signup/options")
        self.adapter.transitions_exercised.add("T1")
        r = self._as_response(cap, s, "sign-up via UI")
        if not r.ok:
            raise CeremonyFailed(f"browser sign-up for {p.name}", r)
        self._export(dev, s)
        cred_id = (cap["request"] or {}).get("credential", {}).get("id") or r.get("credential_id")
        p.credentials.append(BrowserCredential(cred_id, p.name, "device-1"))
        p.user_id = r.get("user", "id")
        p.sessions["main"] = s

    def login(self, world, p, s, cred, *, username=None, mutation=CONFORMING):
        if mutation is not None and mutation != CONFORMING:
            self.require_mutation()
        dev = self._device(cred.owner, cred.device)
        self._import(dev, s)
        self._goto(dev, self.paths.get("login_path", "/"))
        dev.page.fill("#li-username", username or p.username)
        start = len(dev.captured)
        dev.page.click("#li-btn")
        cap = self._wait_for(dev, "/api/login/verify", start)
        self.adapter.transitions_exercised.add("T2")
        r = self._as_response(cap, s, "sign-in via UI")
        self._export(dev, s)
        return r, cap["request"].get("credential") if isinstance(cap["request"], dict) else None

    def add_credential(self, world, p, s, *, device: str = "device-2", mutation=CONFORMING,
                       extra: dict | None = None, register_to=None):
        if extra or register_to is not None or (mutation is not None and mutation != CONFORMING):
            raise HarnessUnsupported("the UI cannot send extra fields or forged ceremonies")
        dev = self._device(p.name, device)
        self._import(dev, s)
        self._goto(dev, self.paths.get("dashboard_path", "/dashboard"))
        dev.page.wait_for_selector("[data-testid=cred-row]")
        start = len(dev.captured)
        dev.page.click("#pk-add")
        cap = self._wait_for(dev, "/api/credentials/verify", start)
        self.adapter.transitions_exercised.add("T3")
        r = self._as_response(cap, s, "add passkey via UI")
        if not r.ok:
            raise CeremonyFailed("browser add passkey", r)
        self._export(dev, s)
        cred = BrowserCredential(cap["request"]["credential"]["id"], p.name, device)
        p.credentials.append(cred)
        return cred, r

    def reauth(self, world, p, s, cred=None):
        cred = cred or p.credentials[0]
        dev = self._device(cred.owner, cred.device)
        self._import(dev, s)
        self._goto(dev, self.paths.get("dashboard_path", "/dashboard"))
        start = len(dev.captured)
        dev.page.click("#reauth-btn")
        cap = self._wait_for(dev, "/api/reauth/verify", start)
        self.adapter.transitions_exercised.add("T6")
        r = self._as_response(cap, s, "step-up via UI")
        self._export(dev, s)
        if not r.ok:
            raise CeremonyFailed("browser re-auth", r)
        return r

    def recover(self, world, p, s, token: str, *, extra: dict | None = None,
                owner_name: str | None = None):
        if extra:
            raise HarnessUnsupported("the UI cannot send extra recovery fields")
        n = sum(1 for k in self.devices if k.startswith(f"{p.name}/recovery"))
        dev = self._device(p.name, f"recovery-{n + 1}")
        self._import(dev, s)
        self._goto(dev, self.paths.get("recover_path", "/recover") + f"?token={token}")
        start = len(dev.captured)
        dev.page.click("#rv-btn")
        cap = self._wait_for(dev, "/api/recovery/verify", start, fail_fragment="/api/recovery/options")
        self.adapter.transitions_exercised.add("T10")
        r = self._as_response(cap, s, "recovery via UI")
        if "/recovery/options" in cap["url"]:
            return None, r
        self._export(dev, s)
        cid = (cap["request"] or {}).get("credential", {}).get("id")
        cred = BrowserCredential(cid, owner_name or p.name, dev.name.split("/", 1)[1])
        return cred, r

    def reset(self) -> None:
        """Fresh devices for every check (the target's data is reset too).

        Besides isolation this matters practically: Chrome's virtual
        authenticator holds a small number of resident credentials."""
        for dev in self.devices.values():
            try:
                dev.context.unroute_all(behavior="ignoreErrors")
                dev.page.goto("about:blank")
                dev.context.close()
            except Exception:  # noqa: BLE001
                pass
        self.devices.clear()

    def close(self) -> None:
        self.reset()
        try:
            self.browser.close()
        except Exception:  # noqa: BLE001
            pass
        finally:
            self._pw.stop()

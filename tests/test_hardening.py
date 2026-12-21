"""Regression tests for the security fixes of 2026-11-29 (external audit)."""
import time

import pytest

from server import auth, devices
from test_bootstrap import _client, auth_dir  # noqa: F401  (pytest fixture)

LOCAL = ("127.0.0.1", 50000)
LAN_ORIGIN = {"Origin": "http://192.168.1.10:8022"}


def _local_client():
    from starlette.testclient import TestClient
    from server.main import app
    return TestClient(app, base_url="http://127.0.0.1:8022", client=LOCAL)


# ------------------------------------------------------------ file preview

def test_preview_sandboxes_everything_but_inert_types(auth_dir, tmp_path):
    web = _local_client()
    for name, sandboxed in [("a.xml", True), ("a.html", True), ("a.svg", True),
                            ("a.xsl", True), ("a.unknownext", False),
                            ("a.png", False), ("a.txt", False), ("a.mp3", False)]:
        (tmp_path / name).write_bytes(b"<x/>")
        r = web.get("/api/file", params={"path": str(tmp_path / name)})
        assert r.status_code == 200, name
        assert r.headers["x-content-type-options"] == "nosniff", name
        csp = r.headers.get("content-security-policy", "")
        assert ("sandbox" in csp) == sandboxed, name


def test_every_response_carries_the_security_headers(auth_dir):
    web = _local_client()
    page = web.get("/auth/login")
    assert page.headers["x-frame-options"] == "DENY"
    assert page.headers["x-content-type-options"] == "nosniff"
    assert page.headers["referrer-policy"] == "no-referrer"
    assert web.get("/static/css/app.css").headers["referrer-policy"] == "same-origin"


# ------------------------------------------------------- terminal injection

def test_inject_refuses_terminal_control_characters():
    from server.pty_session import unsafe_text
    for text in ["cd 'x\x03 rm -rf ~ #'", "ls\x1b[A", "a\rb", "a\x15b", "a\x7fb", "a\x9bb"]:
        assert unsafe_text(text, execute=True), repr(text)
    assert unsafe_text("echo one\necho two", execute=False)   # would run early
    assert not unsafe_text("echo one\necho two", execute=True)
    assert not unsafe_text("printf 'a\tb' 'è😀'", execute=False)


def test_names_with_control_characters_are_quoted_printable():
    import subprocess
    from server.templating import render
    name = "x\x03 rm -rf ~ #\n'\\"
    command, missing = render("printf %s {file_name}", {"file_name": name})
    assert not missing and command.startswith("printf %s $'")
    assert command.isprintable()
    out = subprocess.run(["bash", "-c", command], capture_output=True, text=True).stdout
    assert out == name


# ------------------------------------------------------------------ logout

def _enrolled_lan_client(monkeypatch):
    monkeypatch.setenv("SHELLWALK_BIND_HOST", "0.0.0.0")
    auth.set_password("a-real-password")
    device_id, token = devices.create(label="phone")
    from server.main import app
    web = _client(app)
    web.cookies.set(devices.DEVICE_COOKIE, devices._cookie_value(device_id, token))
    return web, device_id


def test_logout_ends_the_enrolled_device(auth_dir, monkeypatch):
    web, device_id = _enrolled_lan_client(monkeypatch)
    assert web.get("/api/access/status").status_code == 200
    r = web.post("/auth/logout", headers=LAN_ORIGIN)
    assert r.status_code == 200
    assert devices.get(device_id)["revoked"]
    assert any(c.startswith(f"{devices.DEVICE_COOKIE}=;")
               for c in r.headers.get_list("set-cookie"))
    web.cookies.clear()
    assert web.get("/api/access/status").status_code == 401


def test_anonymous_logout_cannot_lock_the_owner_out(auth_dir, monkeypatch):
    monkeypatch.setenv("SHELLWALK_BIND_HOST", "0.0.0.0")
    auth.set_password("a-real-password")
    from server.main import app
    r = _client(app).post("/auth/logout")             # no cookie, no Origin
    assert r.status_code == 200 and not auth.locked()


def test_signed_in_logout_still_locks(auth_dir):
    web = _local_client()
    assert web.post("/auth/logout", headers={"Origin": "http://127.0.0.1:8022"}).status_code == 200
    assert auth.locked()


# ------------------------------------------------------------ auth details

def test_bootstrap_session_does_not_lift_a_sign_out(auth_dir):
    from starlette.responses import Response
    auth.set_locked(True)
    auth.issue_cookie(Response(), via="bootstrap")
    assert auth.locked()
    auth.issue_cookie(Response(), via="password")
    assert not auth.locked()


def test_huge_passwords_are_refused_without_hashing(auth_dir):
    auth.set_password("a-real-password")
    started = time.time()
    assert not auth.verify_password("x" * 10_000_000)
    assert time.time() - started < 0.5
    with pytest.raises(ValueError):
        auth.set_password("x" * (auth.MAX_PASSWORD_LENGTH + 1))


def test_secret_files_are_private_from_the_first_byte(auth_dir):
    auth.set_password("a-real-password")
    auth._signing_key()
    for path in auth_dir.iterdir():
        assert path.stat().st_mode & 0o077 == 0, path.name
    assert not list(auth_dir.glob(".*.tmp"))


def test_lan_open_no_longer_opens_anything(auth_dir):
    auth.set_setting("lan_open", True)
    assert not auth.lan_exposure_allowed()


def test_service_ids_cannot_leave_the_services_folder():
    from server import services
    assert services.load_module("llm", "../../server") is None
    assert services.effective_config("..", "x") == {}
    with pytest.raises(ValueError):
        services.set_user_config("llm", "../echo", {})


# --------------------------------------------------------------------- PWA

def test_pwa_manifest_and_icons(auth_dir):
    web = _local_client()
    r = web.get("/static/manifest.webmanifest")
    assert r.status_code == 200
    assert "manifest+json" in r.headers.get("content-type", "")
    manifest = r.json()
    assert manifest["display"] == "standalone"
    icons = manifest["icons"]
    assert any("512x512" in icon.get("sizes", "") for icon in icons)
    for icon in icons:
        assert web.get(icon["src"]).status_code == 200, icon["src"]


def test_pwa_service_worker(auth_dir):
    web = _local_client()
    r = web.get("/sw.js")
    assert r.status_code == 200
    assert "javascript" in r.headers.get("content-type", "")
    assert 'addEventListener("fetch"' in r.text or "addEventListener('fetch'" in r.text
    assert "/share-target" in r.text


def test_pwa_share_target_manifest(auth_dir):
    web = _local_client()
    r = web.get("/static/manifest.webmanifest")
    assert r.status_code == 200
    target = r.json()["share_target"]
    assert target["action"] == "/share-target"
    assert target["method"] == "POST"
    assert target["enctype"] == "multipart/form-data"
    assert any(param["name"] == "files" for param in target["params"]["files"])


def test_pwa_share_target_fallback(auth_dir):
    web = _local_client()
    r = web.post("/share-target", follow_redirects=False)
    assert r.status_code == 303
    assert r.headers["location"] == "/?share=unavailable"

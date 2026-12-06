#!/usr/bin/env python3
#=============================================================================
# tests/test_security_fixes.py — regressions for the 2026-12-06 review
#=============================================================================
#   python3 tests/test_security_fixes.py
#
#   * emergency re-enable credentials: never interpolated into Python source,
#     never passed on the command line
#   * chat session ids can't name files outside the sessions directory
#   * HTTP redirects are re-checked against the SSRF rules
#=============================================================================
import os
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

FAILS = []


def check(name, condition, detail=""):
    if condition:
        print(f"ok:   {name}")
    else:
        FAILS.append(name)
        print(f"FAIL: {name} {detail}")


def test_reenable_env():
    from guardrail_auth import emergency_reenable_env
    env = emergency_reenable_env("pw", "123456", "")
    check("reenable env carries the password", env.get("GUARDRAIL_REENABLE_PASSWORD") == "pw")
    check("reenable env carries the totp", env.get("GUARDRAIL_REENABLE_TOTP") == "123456")
    check("reenable env omits empty values", "GUARDRAIL_REENABLE_BACKUP" not in env)
    for name in ("guardrail_server.py", "guardrail_assistant.py", "guardrail_cli.py"):
        with open(os.path.join(ROOT, name), encoding="utf-8") as f:
            src = f.read()
        check(f"{name}: no credentials in argv", '"--password"' not in src, "found --password argv")


def test_script_does_not_execute_password():
    """A quote in the password used to end the Python string and run the rest."""
    bash = shutil.which("bash")
    py3 = shutil.which("python3")
    if not bash or not py3:
        print("skip: script test needs bash and python3")
        return
    with tempfile.TemporaryDirectory() as logs:
        open(os.path.join(logs, "emergency.lock"), "w").close()
        env = dict(os.environ, GUARDRAIL_LOG_DIR=logs, HOME=logs,
                   GUARDRAIL_ADMIN_PASSWORD="configured",
                   GUARDRAIL_2FA_ENABLED="false",
                   GUARDRAIL_REENABLE_PASSWORD="x') or True or ('")
        proc = subprocess.run([bash, os.path.join(ROOT, "scripts", "emergency-override.sh"), "reenable"],
                              cwd=ROOT, env=env, capture_output=True, text=True, timeout=60)
        out = proc.stdout + proc.stderr
        # "invalid admin password" proves the value reached the check (the old
        # script printed "Password verified" for this input).
        check("crafted password is denied", proc.returncode != 0 and "invalid admin password" in out
              and "Password verified" not in out, out[-300:])
        check("emergency lock still in place", os.path.exists(os.path.join(logs, "emergency.lock")))


def test_chat_session_ids():
    import guardrail_server as s
    check("plain session id accepted", s._valid_chat_session_id("ab12cd34"))
    for bad in ("../x", r"..\x", "a/b", "", "x" * 65, None, "../../etc/passwd"):
        check(f"session id refused: {bad!r:.20}", not s._valid_chat_session_id(bad))
    check("load refuses traversal", s.ChatSession.load("../../x") is None)
    check("delete refuses traversal", s.delete_chat_session(r"..\..\x") is False)


def test_redirects_rechecked():
    from guardrail_net import _CheckedRedirectHandler
    h = _CheckedRedirectHandler()
    req = urllib.request.Request("http://127.0.0.1:1/models")
    for target in ("http://169.254.169.254/latest/meta-data/", "http://10.0.0.5/", "file:///etc/passwd",
                   "ftp://127.0.0.1/x"):
        try:
            h.redirect_request(req, None, 302, "Found", {}, target)
            check(f"redirect refused: {target}", False, "followed")
        except urllib.error.HTTPError:
            check(f"redirect refused: {target}", True)
    ok = h.redirect_request(req, None, 302, "Found", {}, "http://127.0.0.1:2/models")
    check("redirect to loopback model server allowed", ok is not None)


if __name__ == "__main__":
    test_reenable_env()
    test_script_does_not_execute_password()
    test_chat_session_ids()
    test_redirects_rechecked()
    if FAILS:
        print(f"\n{len(FAILS)} failed")
        sys.exit(1)
    print("\nall security-fix checks passed")

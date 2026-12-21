#!/usr/bin/env python3
"""Render the README's images into docs/assets/: the banner, the "how it fits" picture and the conformance
check's real output, each for GitHub's light and dark themes, and the social preview card.

    python3 scripts/readme_shots.py     # needs Playwright with Chromium (CHROMIUM=<binary> to pick one) and make venv

The conformance picture is the check run for real against python/examples/example_server.py on a free port, so
it never shows a result the code does not give. Nothing here runs in CI.
"""

from __future__ import annotations

import html
import os
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "docs" / "assets"
VENV_PY = ROOT / ".venv" / "bin" / "python"
PASSWORD = "readme-demo-password-0123"  # a throwaway instance's page password, never a real one

SCHEMES = {
    "light": {"bg": "#ffffff", "panel": "#f6f8fa", "line": "#d0d7de", "fg": "#1f2328", "muted": "#59636e",
              "accent": "#4f46e5", "ok": "#1a7f37", "skip": "#9a6700"},
    "dark": {"bg": "#0d1117", "panel": "#161b22", "line": "#30363d", "fg": "#f0f6fc", "muted": "#9198a1",
             "accent": "#a5b4fc", "ok": "#3fb950", "skip": "#d29922"},
}

# The mark: a latch bolt sliding into its keeper.
MARK = """<svg class="mark" viewBox="0 0 120 120" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">
<rect x="4" y="4" width="112" height="112" rx="28" fill="{accent}"/>
<rect x="26" y="50" width="52" height="20" rx="10" fill="{bg}"/>
<rect x="70" y="34" width="24" height="52" rx="8" fill="none" stroke="{bg}" stroke-width="8"/>
<circle cx="38" cy="60" r="5" fill="{accent}"/>
</svg>"""

BASE_CSS = """body {{ margin: 0; font-family: -apple-system, "Segoe UI", system-ui, sans-serif; color: {fg}; }}
.mono {{ font-family: ui-monospace, "SFMono-Regular", Menlo, monospace; }}"""

BANNER = """<!doctype html><html><head><style>{css}
body {{ width: 1280px; height: 300px; overflow: hidden; background: transparent; display: flex;
  align-items: center; justify-content: center; }}
.wrap {{ display: flex; align-items: center; gap: 40px; }}
.mark {{ width: 124px; height: 124px; flex: none; }}
h1 {{ font-size: 88px; margin: 0; letter-spacing: -3px; line-height: 1; }}
p {{ font-size: 30px; margin: 12px 0 14px; color: {muted}; }}
.what {{ font-size: 19px; color: {accent}; }}
</style></head><body><div class="wrap">{mark}<div><h1>latchwise</h1>
<p>Sign-in that ships inside your app.</p>
<div class="what mono">accounts &middot; roles &middot; passkeys &middot; backup codes &middot; organization sign-in &middot; audit log</div>
</div></div></body></html>"""

FITS = """<!doctype html><html><head><style>{css}
body {{ width: 1280px; height: 560px; background: {bg}; display: flex; align-items: center; justify-content: center; }}
.row {{ display: flex; align-items: stretch; gap: 0; }}
.box {{ box-sizing: border-box; width: 350px; border: 2px solid {line}; border-radius: 16px; padding: 26px 28px; background: {panel}; }}
.box.ours {{ border-color: {accent}; box-shadow: 0 0 0 4px {accent}22; }}
.tag {{ font-size: 15px; text-transform: uppercase; letter-spacing: 1.5px; color: {muted}; margin-bottom: 8px; }}
.box h2 {{ margin: 0 0 16px; font-size: 30px; }}
.box.ours h2 {{ color: {accent}; }}
ul {{ margin: 0; padding-left: 20px; font-size: 19px; line-height: 1.65; }}
.arrow {{ width: 86px; display: flex; align-items: center; justify-content: center; color: {muted}; font-size: 40px; }}
.foot {{ margin-top: 30px; text-align: center; font-size: 19px; color: {muted}; }}
</style></head><body><div><div class="row">
<div class="box"><div class="tag">yours</div><h2>Your app</h2><ul>
<li>Sign-in, setup and account screens</li><li>Your routes and your look</li><li>Calls the gate on each request</li></ul></div>
<div class="arrow">&rarr;</div>
<div class="box ours"><div class="tag">copied in, pinned by hash</div><h2>latchwise</h2><ul>
<li>Who is asking, and with which role</li><li>Invites, resets, backup codes</li><li>Sessions, agent keys, audit log</li><li>The guess limit</li></ul></div>
<div class="arrow">&rarr;</div>
<div class="box"><div class="tag">well-known libraries</div><h2>The hard parts</h2><ul>
<li class="mono">argon2-cffi</li><li class="mono">py_webauthn</li><li class="mono">Authlib + joserfc</li></ul></div>
</div><div class="foot">No login server to run. No dependency on this repository at run time.</div></div></body></html>"""

TERMINAL = """<!doctype html><html><head><style>{css}
body {{ width: 1280px; background: transparent; padding: 0; }}
.term {{ margin: 24px; border: 1px solid {line}; border-radius: 14px; background: {panel}; overflow: hidden; }}
.bar {{ padding: 14px 20px; border-bottom: 1px solid {line}; color: {muted}; font-size: 17px; }}
pre {{ margin: 0; padding: 20px 24px 24px; font-size: 17px; line-height: 1.6; white-space: pre-wrap; color: {fg}; }}
.p {{ color: {ok}; font-weight: 600; }} .s {{ color: {skip}; font-weight: 600; }} .r {{ color: {accent}; }}
.sum {{ color: {ok}; font-weight: 600; }} .gap {{ color: {muted}; }}
</style></head><body><div class="term"><div class="bar mono">$ python3 conformance/sign_in_check.py --base http://127.0.0.1:8799 --protected /api/state --password-env PAGE_PASSWORD</div>
<pre class="mono">{lines}</pre></div></body></html>"""

CARD = """<!doctype html><html><head><style>{css}
body {{ width: 1280px; height: 640px; background: {bg}; display: flex; align-items: center; justify-content: center; }}
.wrap {{ display: flex; align-items: center; gap: 48px; }}
.mark {{ width: 180px; height: 180px; flex: none; }}
h1 {{ font-size: 110px; margin: 0; letter-spacing: -4px; line-height: 1; }}
p {{ font-size: 36px; margin: 16px 0 18px; color: {muted}; }}
.what {{ font-size: 22px; color: {accent}; }}
</style></head><body><div class="wrap">{mark}<div><h1>latchwise</h1>
<p>Sign-in that ships inside your app.</p>
<div class="what mono">accounts &middot; roles &middot; passkeys &middot; organization sign-in</div>
</div></div></body></html>"""


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def conformance_output() -> list[str]:
    """The check's real output against a throwaway example server."""
    py = str(VENV_PY if VENV_PY.exists() else sys.executable)
    env = {**os.environ, "PYTHONPATH": str(ROOT / "python" / "latchwise"), "PAGE_PASSWORD": PASSWORD}
    with tempfile.TemporaryDirectory() as d:
        pw = Path(d) / "page-password"
        subprocess.run([py, "-c", "import sys, app_gate; from pathlib import Path; "
                        "app_gate.write_password(Path(sys.argv[1]), sys.argv[2])", str(pw), PASSWORD],
                       env=env, check=True, timeout=60)
        port = free_port()
        server = subprocess.Popen([py, str(ROOT / "python" / "examples" / "example_server.py"), "--port", str(port),
                                   "--password-file", str(pw)], env=env, stdout=subprocess.DEVNULL,
                                  stderr=subprocess.DEVNULL)
        try:
            for _ in range(50):
                try:
                    socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
                    break
                except OSError:
                    time.sleep(0.1)
            out = subprocess.run([sys.executable, str(ROOT / "conformance" / "sign_in_check.py"), "--base",
                                  f"http://127.0.0.1:{port}", "--protected", "/api/state", "--password-env",
                                  "PAGE_PASSWORD"], env=env, capture_output=True, text=True, encoding="utf-8",
                                 timeout=300, check=False)
        finally:
            server.terminate()
            server.wait(timeout=30)
    if out.returncode != 0:
        raise SystemExit(f"the conformance check failed against the example server:\n{out.stdout}{out.stderr}")
    return out.stdout.splitlines()


def excerpt(lines: list[str]) -> str:
    """The first line of each rule in the order the check runs them, the skipped line, and the summary."""
    seen, picked = set(), []
    for line in lines[:-1]:
        parts = line.split()
        if len(parts) > 1 and (parts[1] not in seen or parts[0] == "SKIP"):
            seen.add(parts[1])
            picked.append(line)
    shown = []
    for line in picked:
        word, rule, rest = line[:4], line[6:11], line[11:]
        cls = "p" if word == "PASS" else "s"
        shown.append(f'<span class="{cls}">{html.escape(word)}</span>  <span class="r">{html.escape(rule)}</span>'
                     f"{html.escape(rest)}")
    hidden = len(lines) - 1 - len(picked)
    shown.append(f'<span class="gap">... {hidden} more checks, one line each</span>')
    shown.append(f'<span class="sum">{html.escape(lines[-1])}</span>')
    return "\n".join(shown)


def shot(browser, page_html: str, out: Path, width: int, height: int | None, transparent: bool) -> None:
    page = browser.new_page(viewport={"width": width, "height": height or 400}, device_scale_factor=2)
    try:
        page.set_content(page_html)
        page.wait_for_timeout(200)
        page.screenshot(path=str(out), omit_background=transparent, full_page=height is None)
    finally:
        page.close()
    print(f"wrote {out.relative_to(ROOT)}")


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    lines = excerpt(conformance_output())
    with sync_playwright() as pw:
        # CHROMIUM names a browser binary when Playwright's own download does not match its version.
        browser = pw.chromium.launch(executable_path=os.environ.get("CHROMIUM") or None,
                                     args=["--password-store=basic"])
        try:
            for scheme, colours in SCHEMES.items():
                css = BASE_CSS.format(**colours)
                mark = MARK.format(**colours)
                shot(browser, BANNER.format(css=css, mark=mark, **colours), OUT / f"banner-{scheme}.png", 1280, 300,
                     True)
                shot(browser, FITS.format(css=css, **colours), OUT / f"how-it-fits-{scheme}.png", 1280, 560, False)
                shot(browser, TERMINAL.format(css=css, lines=lines, **colours), OUT / f"conformance-{scheme}.png",
                     1280, None, True)
            light = SCHEMES["light"]
            shot(browser, CARD.format(css=BASE_CSS.format(**light), mark=MARK.format(**light), **light),
                 OUT / "social-preview.png", 1280, 640, False)
        finally:
            browser.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())

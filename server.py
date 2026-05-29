"""Camera web app — capture photos via browser, save to local folder, browse gallery.

No external APIs. Photos are saved to ./photos/ as JPEG.

This app is Tailscale-first: it is meant to be reached over your tailnet from any
device (e.g. your phone) regardless of which machine it runs on. It serves HTTPS
using a *real* Let's Encrypt certificate provisioned by Tailscale for this node's
MagicDNS name, so the browser's getUserMedia API works without certificate
warnings (browsers block camera access on insecure origins).

Requires Tailscale:
  - the `tailscale` CLI on PATH and this node logged in, and
  - "HTTPS Certificates" + MagicDNS enabled for the tailnet (admin console, once).
"""

from __future__ import annotations

import base64
import json
import os
import re
import shutil
import subprocess
import sys
from datetime import datetime
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles

ROOT = Path(__file__).parent.resolve()
PHOTO_DIR = ROOT / "photos"
STATIC_DIR = ROOT / "static"
CERT_DIR = ROOT / "certs"
PHOTO_DIR.mkdir(exist_ok=True)
STATIC_DIR.mkdir(exist_ok=True)

ALLOWED_EXT = {".jpg", ".jpeg", ".png", ".webp", ".gif", ".bmp"}
SAFE_NAME = re.compile(r"^[A-Za-z0-9._-]+$")

app = FastAPI(title="Camera App")


@app.get("/")
async def root():
    return RedirectResponse("/static/index.html")


@app.post("/api/capture")
async def capture(request: Request):
    body = await request.json()
    data_url = body.get("image", "")
    if not data_url.startswith("data:image/"):
        raise HTTPException(400, "Expected data URL with image/* MIME type")

    header, _, b64 = data_url.partition(",")
    mime = header.split(";")[0].removeprefix("data:")
    ext = {
        "image/jpeg": ".jpg",
        "image/png": ".png",
        "image/webp": ".webp",
    }.get(mime, ".jpg")

    try:
        raw = base64.b64decode(b64, validate=True)
    except Exception as exc:
        raise HTTPException(400, f"Invalid base64: {exc}")

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")[:-3]
    filename = f"photo_{timestamp}{ext}"
    out_path = PHOTO_DIR / filename
    out_path.write_bytes(raw)

    return {
        "filename": filename,
        "size_bytes": len(raw),
        "url": f"/photos/{filename}",
    }


@app.get("/api/photos")
async def list_photos():
    items = []
    for p in sorted(PHOTO_DIR.iterdir(), key=lambda x: x.stat().st_mtime, reverse=True):
        if not p.is_file() or p.suffix.lower() not in ALLOWED_EXT:
            continue
        st = p.stat()
        items.append({
            "filename": p.name,
            "size_bytes": st.st_size,
            "modified": datetime.fromtimestamp(st.st_mtime).isoformat(timespec="seconds"),
            "url": f"/photos/{p.name}",
        })
    return {"count": len(items), "photos": items}


@app.get("/photos/{name}")
async def get_photo(name: str):
    if not SAFE_NAME.match(name):
        raise HTTPException(400, "Invalid filename")
    path = PHOTO_DIR / name
    if not path.is_file() or path.suffix.lower() not in ALLOWED_EXT:
        raise HTTPException(404, "Not found")
    return FileResponse(path)


@app.delete("/api/photos/{name}")
async def delete_photo(name: str):
    if not SAFE_NAME.match(name):
        raise HTTPException(400, "Invalid filename")
    path = PHOTO_DIR / name
    if not path.is_file() or path.suffix.lower() not in ALLOWED_EXT:
        raise HTTPException(404, "Not found")
    path.unlink()
    return {"deleted": name}


app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


# --- Tailscale integration ---------------------------------------------------

class TailscaleError(RuntimeError):
    """Raised when Tailscale is unavailable or cert provisioning fails."""


def _tailscale_bin() -> str:
    """Locate the tailscale CLI, falling back to the default Windows install path."""
    found = shutil.which("tailscale")
    if found:
        return found
    win_default = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Tailscale" / "tailscale.exe"
    if win_default.exists():
        return str(win_default)
    raise TailscaleError(
        "tailscale CLI not found on PATH. Install Tailscale and ensure this node is logged in."
    )


def get_tailscale_dns_name() -> str:
    """Return this node's MagicDNS name (e.g. 'titan.tailXXXX.ts.net').

    Read dynamically so the app is portable to any machine on the tailnet.
    """
    ts = _tailscale_bin()
    try:
        out = subprocess.run(
            [ts, "status", "--json"],
            capture_output=True, text=True, check=True,
        ).stdout
    except subprocess.CalledProcessError as exc:
        raise TailscaleError(f"`tailscale status` failed: {exc.stderr.strip() or exc}") from exc

    data = json.loads(out)
    dns = (data.get("Self") or {}).get("DNSName", "").rstrip(".")
    if not dns:
        raise TailscaleError(
            "Could not determine this node's MagicDNS name. Is MagicDNS enabled and the node logged in?"
        )
    return dns


def ensure_tailscale_cert(dns_name: str) -> tuple[Path, Path]:
    """Provision (or refresh from cache) a real TLS cert for the MagicDNS name.

    Tailscale handles ACME issuance, caching, and renewal; re-running is cheap
    when a valid cert already exists.
    """
    CERT_DIR.mkdir(exist_ok=True)
    cert_path = CERT_DIR / "cert.pem"
    key_path = CERT_DIR / "key.pem"
    ts = _tailscale_bin()

    try:
        subprocess.run(
            [ts, "cert", "--cert-file", str(cert_path), "--key-file", str(key_path), dns_name],
            capture_output=True, text=True, check=True,
        )
    except subprocess.CalledProcessError as exc:
        raise TailscaleError(
            f"`tailscale cert {dns_name}` failed: {exc.stderr.strip() or exc}\n"
            "Ensure 'HTTPS Certificates' is enabled for your tailnet in the admin console."
        ) from exc

    if not (cert_path.exists() and key_path.exists()):
        raise TailscaleError("tailscale cert reported success but cert/key files are missing.")
    return cert_path, key_path


if __name__ == "__main__":
    import uvicorn

    host = os.environ.get("HOST", "0.0.0.0")
    port = int(os.environ.get("PORT", "8443"))

    try:
        dns_name = get_tailscale_dns_name()
        cert, key = ensure_tailscale_cert(dns_name)
    except TailscaleError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        print("\nThis app requires Tailscale. See the docstring at the top of server.py.", file=sys.stderr)
        sys.exit(1)

    print(f"Photos saved to: {PHOTO_DIR}")
    print(f"Tailscale node:  {dns_name}")
    print(f"Open on any tailnet device:  https://{dns_name}:{port}/")
    uvicorn.run(app, host=host, port=port, ssl_certfile=str(cert), ssl_keyfile=str(key))

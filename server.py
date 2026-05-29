"""Camera web app — capture photos via browser, save to local folder, browse gallery.

No external APIs. Photos are saved to ./photos/ as JPEG.

Serves HTTPS by default (auto-generated self-signed cert) so that the browser's
getUserMedia API works for phones on the same LAN — browsers block camera access
on plain HTTP non-localhost origins.
"""

from __future__ import annotations

import base64
import ipaddress
import os
import re
import socket
from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse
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


def detect_lan_ip() -> str:
    """Best-effort outward-facing LAN IP without sending any traffic."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()


def ensure_cert(lan_ip: str) -> tuple[Path, Path]:
    """Generate a self-signed cert covering localhost + the LAN IP, if missing."""
    CERT_DIR.mkdir(exist_ok=True)
    cert_path = CERT_DIR / "cert.pem"
    key_path = CERT_DIR / "key.pem"

    # Regenerate if the LAN IP changed (so the cert always matches the URL).
    marker = CERT_DIR / "lan_ip.txt"
    if cert_path.exists() and key_path.exists() and marker.exists() and marker.read_text().strip() == lan_ip:
        return cert_path, key_path

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "cameraapp-local")])

    san = [x509.DNSName("localhost"), x509.IPAddress(ipaddress.IPv4Address("127.0.0.1"))]
    try:
        san.append(x509.IPAddress(ipaddress.IPv4Address(lan_ip)))
    except ValueError:
        pass

    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=825))
        .add_extension(x509.SubjectAlternativeName(san), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )

    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    ))
    marker.write_text(lan_ip)
    print(f"Generated self-signed cert at {cert_path} (CN=cameraapp-local, SAN includes {lan_ip})")
    return cert_path, key_path


if __name__ == "__main__":
    import uvicorn
    host = os.environ.get("HOST", "0.0.0.0")
    port = int(os.environ.get("PORT", "8000"))
    use_https = os.environ.get("HTTPS", "1") != "0"
    lan_ip = detect_lan_ip()

    print(f"Photos saved to: {PHOTO_DIR}")
    if use_https:
        cert, key = ensure_cert(lan_ip)
        print(f"Local:  https://localhost:{port}/")
        print(f"Phone:  https://{lan_ip}:{port}/   (same WiFi — accept the cert warning)")
        uvicorn.run(app, host=host, port=port, ssl_certfile=str(cert), ssl_keyfile=str(key))
    else:
        print(f"Local:  http://localhost:{port}/")
        print(f"LAN:    http://{lan_ip}:{port}/   (camera will NOT work on phone over plain HTTP)")
        uvicorn.run(app, host=host, port=port)

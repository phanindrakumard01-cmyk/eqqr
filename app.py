"""Encrypted QR Code Generator with Fingerprint Authentication (Flask backend)."""
import os, re, json, uuid, hmac, hashlib, base64, io, sqlite3, secrets
from flask import Flask, request, jsonify, session, render_template
from werkzeug.middleware.proxy_fix import ProxyFix

import qrcode, cv2, numpy as np
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from webauthn import (generate_registration_options, verify_registration_response,
                      generate_authentication_options, verify_authentication_response, options_to_json)
from webauthn.helpers import base64url_to_bytes, bytes_to_base64url
from webauthn.helpers.structs import (AuthenticatorSelectionCriteria, AuthenticatorAttachment,
                                      UserVerificationRequirement, PublicKeyCredentialDescriptor)

BASE = os.path.dirname(os.path.abspath(__file__))
DB = os.path.join(BASE, "eqr.db")
KEYFILE = os.path.join(BASE, "secret.key")
if not os.path.exists(KEYFILE):
    open(KEYFILE, "wb").write(secrets.token_bytes(32))
MASTER = open(KEYFILE, "rb").read()

app = Flask(__name__)
app.wsgi_app = ProxyFix(app.wsgi_app, x_proto=1, x_host=1)
app.secret_key = MASTER
MAX_LEN = 250

def db():
    c = sqlite3.connect(DB); c.row_factory = sqlite3.Row; return c

with db() as c:
    c.execute("""CREATE TABLE IF NOT EXISTS senders(id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT,
        email TEXT UNIQUE, cred_id BLOB, pubkey BLOB, sign_count INTEGER)""")
    c.execute("""CREATE TABLE IF NOT EXISTS messages(mid TEXT PRIMARY KEY, sender_id INTEGER,
        created TEXT DEFAULT CURRENT_TIMESTAMP)""")

def err(msg, code=400): return jsonify(error=msg), code
def rp(): return request.host.split(":")[0], request.host_url.rstrip("/")
def aes_key(mid): return hmac.new(MASTER, mid.encode(), hashlib.sha256).digest()[:16]  # AES-128 key

def parse_payload(text):
    try:
        p = json.loads(text)
        assert p["app"] == "EQR" and all(k in p for k in ("mid", "sid", "ct"))
    except Exception:
        return None, None, None
    with db() as c:
        m = c.execute("SELECT * FROM messages WHERE mid=? AND sender_id=?", (p["mid"], p["sid"])).fetchone()
        s = c.execute("SELECT * FROM senders WHERE id=?", (p["sid"],)).fetchone()
    return (p, m, s) if m and s else (None, None, None)

@app.get("/")
def index(): return render_template("index.html")

@app.get("/api/senders")
def senders():
    with db() as c:
        return jsonify([dict(id=r["id"], name=r["name"], email=r["email"]) for r in c.execute("SELECT * FROM senders")])

# ---- Module 1: registration (WebAuthn) ----
@app.post("/api/register/options")
def reg_options():
    d = request.get_json(silent=True) or {}
    name, email = (d.get("name") or "").strip(), (d.get("email") or "").strip().lower()
    if len(name) < 2: return err("Enter a valid name (minimum 2 characters).")
    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email): return err("Enter a valid email address.")
    with db() as c:
        if c.execute("SELECT 1 FROM senders WHERE email=?", (email,)).fetchone():
            return err("This email is already registered.", 409)
    rp_id, _ = rp()
    o = generate_registration_options(rp_id=rp_id, rp_name="Encrypted QR Generator", user_id=secrets.token_bytes(16),
        user_name=email, user_display_name=name,
        authenticator_selection=AuthenticatorSelectionCriteria(
            authenticator_attachment=AuthenticatorAttachment.PLATFORM,
            user_verification=UserVerificationRequirement.REQUIRED))
    session["reg"] = dict(name=name, email=email, ch=bytes_to_base64url(o.challenge))
    return json.loads(options_to_json(o))

@app.post("/api/register/verify")
def reg_verify():
    r = session.pop("reg", None)
    if not r: return err("Registration session expired. Start again.")
    rp_id, origin = rp()
    try:
        v = verify_registration_response(credential=request.get_json()["credential"],
            expected_challenge=base64url_to_bytes(r["ch"]), expected_rp_id=rp_id,
            expected_origin=origin, require_user_verification=True)
    except Exception as e:
        return err(f"Fingerprint registration failed: {e}")
    with db() as c:
        c.execute("INSERT INTO senders(name,email,cred_id,pubkey,sign_count) VALUES(?,?,?,?,?)",
                  (r["name"], r["email"], v.credential_id, v.credential_public_key, v.sign_count))
    return jsonify(ok=True)

# ---- Modules 2 & 3: AES-128 encryption + QR ----
@app.post("/api/encrypt")
def encrypt():
    d = request.get_json(silent=True) or {}
    msg = (d.get("message") or "").strip()
    with db() as c:
        s = c.execute("SELECT id FROM senders WHERE id=?", (d.get("sender_id"),)).fetchone()
        if not s: return err("Select a registered sender first.")
        if not msg: return err("Enter a confidential message.")
        if len(msg) > MAX_LEN: return err(f"Message too long (max {MAX_LEN} characters).")
        mid = uuid.uuid4().hex[:12]
        c.execute("INSERT INTO messages(mid,sender_id) VALUES(?,?)", (mid, s["id"]))
    nonce = os.urandom(12)
    ct = AESGCM(aes_key(mid)).encrypt(nonce, msg.encode(), mid.encode())
    payload = json.dumps(dict(app="EQR", v=1, mid=mid, sid=s["id"],
                              ct=base64.b64encode(nonce + ct).decode()), separators=(",", ":"))
    qr = qrcode.QRCode(error_correction=qrcode.constants.ERROR_CORRECT_M, box_size=8, border=4)
    qr.add_data(payload); qr.make(fit=True)
    buf = io.BytesIO(); qr.make_image(fill_color="black", back_color="white").save(buf, "PNG")
    return jsonify(qr="data:image/png;base64," + base64.b64encode(buf.getvalue()).decode(),
                   ciphertext=base64.b64encode(nonce + ct).decode())

# ---- Module 4: QR scanner (OpenCV) ----
@app.post("/api/scan")
def scan():
    f = request.files.get("image")
    if not f: return err("No image received.")
    img = cv2.imdecode(np.frombuffer(f.read(), np.uint8), cv2.IMREAD_COLOR)
    if img is None: return err("Invalid image file.")
    det = cv2.QRCodeDetector()
    text = det.detectAndDecode(img)[0] or det.detectAndDecode(cv2.resize(img, None, fx=2, fy=2))[0]
    if not text: return err("No QR code detected. Try a clearer image.")
    p, m, s = parse_payload(text)
    if not p: return err("Invalid or unrecognised QR code (not generated by this system).")
    return jsonify(payload=text, sender=s["name"], created=m["created"], mid=p["mid"])

# ---- Module 5: fingerprint authentication ----
@app.post("/api/auth/options")
def auth_options():
    p, m, s = parse_payload((request.get_json(silent=True) or {}).get("payload", ""))
    if not p: return err("Invalid QR payload.")
    o = generate_authentication_options(rp_id=rp()[0], user_verification=UserVerificationRequirement.REQUIRED,
        allow_credentials=[PublicKeyCredentialDescriptor(id=s["cred_id"])])
    session["auth"] = dict(mid=p["mid"], ch=bytes_to_base64url(o.challenge))
    return json.loads(options_to_json(o))

# ---- Module 6: decryption only after successful authentication ----
@app.post("/api/auth/verify")
def auth_verify():
    d = request.get_json(silent=True) or {}
    p, m, s = parse_payload(d.get("payload", ""))
    a = session.pop("auth", None)
    if not p or not a or a["mid"] != p["mid"]: return err("Authentication session invalid. Scan again.", 403)
    rp_id, origin = rp()
    try:
        v = verify_authentication_response(credential=d["credential"],
            expected_challenge=base64url_to_bytes(a["ch"]), expected_rp_id=rp_id, expected_origin=origin,
            credential_public_key=s["pubkey"], credential_current_sign_count=s["sign_count"],
            require_user_verification=True)
    except Exception:
        return err("Access denied: fingerprint authentication failed.", 403)
    with db() as c: c.execute("UPDATE senders SET sign_count=? WHERE id=?", (v.new_sign_count, s["id"]))
    try:
        raw = base64.b64decode(p["ct"])
        msg = AESGCM(aes_key(p["mid"])).decrypt(raw[:12], raw[12:], p["mid"].encode()).decode()
    except Exception:
        return err("Decryption failed: QR data was tampered with.", 400)
    return jsonify(message=msg, sender=s["name"])

if __name__ == "__main__":
    app.run(host="localhost", port=5000, debug=True,use_reloader=False)
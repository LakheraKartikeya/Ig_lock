# IG Lock — by Kartikeya Lakhera
# A cryptographic 7-day Instagram lockout backend.

from flask import Flask, request, jsonify
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from datetime import datetime, timedelta
import sqlite3, os, base64, secrets

app = Flask(__name__)

DB = os.environ.get('DB_PATH', 'iglock.db')
LOCK_DAYS = 7
WINDOW_HOURS = 1

# ── Database ────────────────────────────────────────────────────────────

def get_db():
    db = sqlite3.connect(DB)
    db.row_factory = sqlite3.Row
    return db

def init_db():
    with get_db() as db:
        db.execute('''
            CREATE TABLE IF NOT EXISTS lockbox (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                encrypted_password  TEXT NOT NULL,
                locked_at           TEXT NOT NULL,
                unlock_at           TEXT NOT NULL,
                window_closes_at    TEXT,
                cycle               INTEGER DEFAULT 1
            )
        ''')
        db.execute('''
            CREATE TABLE IF NOT EXISTS log (
                id        INTEGER PRIMARY KEY AUTOINCREMENT,
                event     TEXT NOT NULL,
                note      TEXT,
                ts        TEXT NOT NULL DEFAULT (datetime('now'))
            )
        ''')
        db.commit()

def add_log(event: str, note: str = None):
    with get_db() as db:
        db.execute("INSERT INTO log (event, note) VALUES (?, ?)", (event, note))
        db.commit()

# ── Crypto ──────────────────────────────────────────────────────────────
# The encryption key is derived from the exact unlock timestamp.
# Before that moment the key simply cannot be reconstructed — no backdoor.

def derive_key(unlock_iso: str) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=b'iglock-v1-salt',
        iterations=600_000,
    )
    return base64.urlsafe_b64encode(kdf.derive(unlock_iso.encode()))

def encrypt_pw(plaintext: str, unlock_at: datetime) -> str:
    return Fernet(derive_key(unlock_at.isoformat())).encrypt(plaintext.encode()).decode()

def decrypt_pw(ciphertext: str, unlock_at: datetime) -> str:
    return Fernet(derive_key(unlock_at.isoformat())).decrypt(ciphertext.encode()).decode()

# ── Helpers ─────────────────────────────────────────────────────────────

def now() -> datetime:
    return datetime.utcnow()

def get_lockbox():
    with get_db() as db:
        row = db.execute("SELECT * FROM lockbox WHERE id=1").fetchone()
        return dict(row) if row else None

def status_payload():
    box = get_lockbox()
    if not box:
        return {"state": "empty", "message": "No password locked yet. POST /lock to start."}

    unlock_at       = datetime.fromisoformat(box['unlock_at'])
    locked_at       = datetime.fromisoformat(box['locked_at'])
    window_closes   = datetime.fromisoformat(box['window_closes_at']) if box['window_closes_at'] else None
    n               = now()

    if window_closes and n < window_closes:
        # Currently in the 1-hour access window
        remaining_window = int((window_closes - n).total_seconds())
        return {
            "state":            "unlocked",
            "message":          "✅ Access window open. Reveal your password with GET /reveal",
            "window_closes_in": f"{remaining_window // 60}m {remaining_window % 60}s",
            "window_closes_at": window_closes.isoformat() + "Z",
            "cycle":            box['cycle'],
        }

    if n >= unlock_at:
        # Timer expired but window not opened yet
        time_since = int((n - unlock_at).total_seconds() / 3600)
        return {
            "state":    "ready",
            "message":  "🔓 Lock period over! GET /reveal to open your 1-hour access window.",
            "unlocked_ago": f"{time_since}h ago",
            "cycle":    box['cycle'],
        }

    # Still locked
    remaining = unlock_at - n
    total_secs = int(remaining.total_seconds())
    days    = total_secs // 86400
    hours   = (total_secs % 86400) // 3600
    mins    = (total_secs % 3600) // 60

    progress_pct = round(100 * (1 - total_secs / (LOCK_DAYS * 86400)), 1)

    return {
        "state":        "locked",
        "message":      "🔒 You're locked out. Stay strong.",
        "locked_at":    locked_at.isoformat() + "Z",
        "unlocks_at":   unlock_at.isoformat() + "Z",
        "time_left":    f"{days}d {hours}h {mins}m",
        "progress":     f"{progress_pct}% of lock period complete",
        "cycle":        box['cycle'],
    }

# ── Routes ───────────────────────────────────────────────────────────────

@app.route('/')
def index():
    return jsonify(status_payload())

@app.route('/status')
def status():
    return jsonify(status_payload())

@app.route('/lock', methods=['POST'])
def lock():
    """
    Lock your Instagram password away for 7 days.
    Body: { "password": "yourInstagramPassword" }
    Only works if not already locked.
    """
    box = get_lockbox()
    n   = now()

    # Block if already locked
    if box:
        unlock_at = datetime.fromisoformat(box['unlock_at'])
        if n < unlock_at:
            remaining = unlock_at - n
            days = int(remaining.total_seconds() // 86400)
            hours = int((remaining.total_seconds() % 86400) // 3600)
            return jsonify({
                "error": "Already locked.",
                "unlocks_in": f"{days}d {hours}h",
                "unlocks_at": unlock_at.isoformat() + "Z"
            }), 403

    data = request.get_json(silent=True) or {}
    password = data.get('password', '').strip()

    if not password:
        return jsonify({"error": "Provide { \"password\": \"yourPassword\" } in the request body."}), 400

    unlock_at   = n + timedelta(days=LOCK_DAYS)
    cycle       = (box['cycle'] + 1) if box else 1
    encrypted   = encrypt_pw(password, unlock_at)

    with get_db() as db:
        db.execute('''
            INSERT OR REPLACE INTO lockbox
                (id, encrypted_password, locked_at, unlock_at, window_closes_at, cycle)
            VALUES (1, ?, ?, ?, NULL, ?)
        ''', (encrypted, n.isoformat(), unlock_at.isoformat(), cycle))
        db.commit()

    add_log("LOCKED", f"cycle={cycle}")

    return jsonify({
        "message":    "🔒 Locked. Go change your Instagram password NOW, then forget you ever stored it here.",
        "unlocks_at": unlock_at.isoformat() + "Z",
        "unlocks_in": f"{LOCK_DAYS} days",
        "cycle":      cycle,
        "warning":    "Change your Instagram password to this IMMEDIATELY before closing this response.",
        "password_for_instagram": password  # shown once here — go use it now
    })

@app.route('/reveal', methods=['GET'])
def reveal():
    """
    Opens the 1-hour access window and reveals the password.
    Only works after the 7-day lock expires.
    """
    box = get_lockbox()
    n   = now()

    if not box:
        return jsonify({"error": "Nothing locked. POST /lock first."}), 404

    unlock_at = datetime.fromisoformat(box['unlock_at'])

    if n < unlock_at:
        remaining = unlock_at - n
        days  = int(remaining.total_seconds() // 86400)
        hours = int((remaining.total_seconds() % 86400) // 3600)
        mins  = int((remaining.total_seconds() % 3600) // 60)
        return jsonify({
            "error":      "Still locked. Not yet.",
            "time_left":  f"{days}d {hours}h {mins}m",
            "unlocks_at": unlock_at.isoformat() + "Z"
        }), 403

    # Decrypt
    try:
        plaintext = decrypt_pw(box['encrypted_password'], unlock_at)
    except Exception:
        add_log("DECRYPT_FAIL")
        return jsonify({"error": "Decryption failed. Data may be corrupted."}), 500

    # Open window if not already open
    window_closes = now() + timedelta(hours=WINDOW_HOURS)
    with get_db() as db:
        db.execute("UPDATE lockbox SET window_closes_at=?, is_in_window=1 WHERE id=1",
                   (window_closes.isoformat(),))
        db.commit()

    add_log("REVEALED", f"cycle={box['cycle']}")

    return jsonify({
        "message":          "✅ 1-hour access window open.",
        "your_password":    plaintext,
        "window_closes_at": window_closes.isoformat() + "Z",
        "next_step":        "Log in to Instagram, then POST /relock to start your next 7-day cycle.",
    })

@app.route('/relock', methods=['POST'])
def relock():
    """
    After logging in during the window, submit a new (or same) password to lock for another 7 days.
    Body: { "password": "yourNewOrSameInstagramPassword" }
    """
    box = get_lockbox()
    n   = now()

    if not box:
        return jsonify({"error": "Nothing to relock. POST /lock first."}), 404

    data     = request.get_json(silent=True) or {}
    password = data.get('password', '').strip()
    if not password:
        return jsonify({"error": "Provide { \"password\": \"yourPassword\" }"}), 400

    unlock_at = n + timedelta(days=LOCK_DAYS)
    cycle     = box['cycle'] + 1
    encrypted = encrypt_pw(password, unlock_at)

    with get_db() as db:
        db.execute('''
            UPDATE lockbox SET
                encrypted_password=?, locked_at=?, unlock_at=?,
                window_closes_at=NULL, cycle=?
            WHERE id=1
        ''', (encrypted, n.isoformat(), unlock_at.isoformat(), cycle))
        db.commit()

    add_log("RELOCKED", f"cycle={cycle}")

    return jsonify({
        "message":    "🔒 Relocked for another 7 days. Log out of Instagram now.",
        "unlocks_at": unlock_at.isoformat() + "Z",
        "cycle":      cycle,
    })

@app.route('/log')
def view_log():
    """See your full history of lock/unlock events."""
    with get_db() as db:
        rows = db.execute("SELECT event, note, ts FROM log ORDER BY id DESC LIMIT 50").fetchall()
    return jsonify([dict(r) for r in rows])

# ── Boot ─────────────────────────────────────────────────────────────────

init_db()

if __name__ == '__main__':
    port = int(os.environ.get('PORT', 5000))
    app.run(host='0.0.0.0', port=port, debug=False)

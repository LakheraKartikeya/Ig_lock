# IG Lock

> Built by **Kartikeya Lakhera**

A cryptographic 7-day Instagram lockout backend.
Your password is AES-encrypted with a key derived from the unlock timestamp.
It literally cannot be decrypted before 7 days are up.

---

## How to use (API)

### 1. Lock yourself out
POST /lock
Body: { "password": "yourCurrentInstagramPassword" }
→ Returns your password one last time.
→ Immediately go to Instagram and change your password to a new one.
→ Come back and POST /lock with that new password.
→ Done. You are locked out for 7 days.

### 2. Check status anytime
GET /status

### 3. After 7 days — reveal your password
GET /reveal
→ Opens a 1-hour window and shows your password.
→ Log in to Instagram.

### 4. Start the next 7-day cycle
POST /relock
Body: { "password": "yourInstagramPassword" }
→ Locks again immediately for another 7 days.
→ Log out of Instagram now.

### 5. View history
GET /log

---

## Host FREE on Railway

1. Go to https://railway.app — create free account
2. Put app.py, requirements.txt, Procfile in a GitHub repo
3. Railway → New Project → Deploy from GitHub → select your repo
4. Add env variable: SECRET_KEY = any long random string
5. Railway gives you a public URL instantly

## Alternative free hosts

- Render.com — 750h/mo free (15min cold start delay)
- Fly.io — free tier (needs credit card)

---

## The trick to make it work

Once deployed, bookmark ONLY the /status URL.
Do NOT save /reveal anywhere easy.
The friction is the feature.

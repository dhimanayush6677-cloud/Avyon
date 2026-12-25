import os, json, secrets
from datetime import datetime, timedelta, timezone
from functools import wraps
from urllib.parse import urlencode

import requests
from flask import Flask, jsonify, redirect, request, session, abort, g


def env(*names):
    for n in names:
        v = os.environ.get(n, "").strip()
        if v:
            return v
    return ""


CLIENT_ID = env("DISCORD_CLIENT_ID", "CLIENT_ID")
CLIENT_SECRET = env("DISCORD_CLIENT_SECRET", "CLIENT_SECRET")
BOT_TOKEN = env("DISCORD_BOT_TOKEN", "BOT_TOKEN", "TOKEN")
REDIRECT_URI = env("REDIRECT_URI")  # https://your-site.vercel.app/callback
SECRET_KEY = env("SECRET_KEY")
SB_URL = env("SUPABASE_URL").rstrip("/")
SB_KEY = env("SUPABASE_SECRET_KEY", "SUPABASE_SERVICE_ROLE_KEY")
REQUIRED = {"DISCORD_CLIENT_ID": CLIENT_ID, "DISCORD_CLIENT_SECRET": CLIENT_SECRET,
            "DISCORD_BOT_TOKEN": BOT_TOKEN, "REDIRECT_URI": REDIRECT_URI, "SECRET_KEY": SECRET_KEY,
            "SUPABASE_URL": SB_URL, "SUPABASE_SECRET_KEY": SB_KEY}
API = "https://discord.com/api/v10"
BOT = {"Authorization": f"Bot {BOT_TOKEN}"}

app = Flask(__name__, static_folder=None)
app.secret_key = SECRET_KEY or "unset"
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax",
                  SESSION_COOKIE_SECURE=REDIRECT_URI.startswith("https"))


@app.before_request
def check_env():
    missing = [n for n, v in REQUIRED.items() if not v]
    if missing and request.path != "/api/health":
        return jsonify(error="missing environment variables", missing=missing), 500


# ---- tiny key-value store on Supabase (table "kv") ----
def sb(extra=None):
    h = {"apikey": SB_KEY}
    if SB_KEY.startswith("eyJ"):
        h["Authorization"] = f"Bearer {SB_KEY}"
    h.update(extra or {})
    return h


def kv_get(key):
    x = requests.get(f"{SB_URL}/rest/v1/kv", headers=sb(), timeout=8,
                     params={"key": f"eq.{key}", "select": "value,expires_at"})
    x.raise_for_status()
    rows = x.json()
    if not rows:
        return None
    exp = rows[0].get("expires_at")
    if exp:
        try:
            if datetime.fromisoformat(exp.replace("Z", "+00:00")) < datetime.now(timezone.utc):
                return None
        except ValueError:
            pass
    return rows[0]["value"]


def kv_set(key, value, ttl=None):
    exp = (datetime.now(timezone.utc) + timedelta(seconds=ttl)).isoformat() if ttl else None
    x = requests.post(f"{SB_URL}/rest/v1/kv", params={"on_conflict": "key"}, timeout=8,
                      headers=sb({"Prefer": "resolution=merge-duplicates,return=minimal"}),
                      json={"key": key, "value": value, "expires_at": exp})
    x.raise_for_status()


def kv_del(key):
    requests.delete(f"{SB_URL}/rest/v1/kv", headers=sb(), params={"key": f"eq.{key}"}, timeout=8)


@app.route("/api/health")
def health():
    out = {n: bool(v) for n, v in REQUIRED.items()}
    try:
        kv_get("health")
        out["database"] = "ok"
    except Exception as e:
        out["database"] = "error: " + type(e).__name__
        resp = getattr(e, "response", None)
        if resp is not None:
            out["status"] = resp.status_code
            out["detail"] = resp.text[:200]
    return jsonify(out)


def api(f):
    @wraps(f)
    def w(*a, **k):
        sid = session.get("sid")
        raw = kv_get(f"sess:{sid}") if sid else None
        if not raw:
            return jsonify(error="login"), 401
        g.s = json.loads(raw)
        return f(*a, **k)
    return w


def check_csrf():
    if request.headers.get("X-CSRF") != g.s["csrf"]:
        abort(400)


def manageable():
    x = requests.get(f"{API}/users/@me/guilds", timeout=10,
                     headers={"Authorization": f"Bearer {g.s['token']}"})
    if x.status_code != 200:
        return []
    return [i for i in x.json()
            if i.get("owner") or int(i["permissions"]) & 0x20 or int(i["permissions"]) & 0x8]


def require_guild(gid):
    if not any(i["id"] == gid for i in manageable()):
        abort(403)


def guild_channels(gid):
    x = requests.get(f"{API}/guilds/{gid}/channels", headers=BOT, timeout=10)
    if x.status_code != 200:
        return None
    return [{"id": c["id"], "name": c["name"]} for c in x.json() if c["type"] in (0, 5)]


def clean(d):
    if not isinstance(d, dict) or len(d) > 400:
        abort(400)
    out = {}
    for k, v in d.items():
        if not isinstance(k, str) or len(k) > 100:
            abort(400)
        if isinstance(v, str):
            v = v[:4096]
        elif not isinstance(v, (bool, int, float)):
            abort(400)
        out[k] = v
    return out


def discord_auth(scope, extra=None):
    session["state"] = secrets.token_urlsafe(16)
    q = {"client_id": CLIENT_ID, "redirect_uri": REDIRECT_URI, "response_type": "code",
         "scope": scope, "state": session["state"]}
    q.update(extra or {})
    return redirect(f"https://discord.com/oauth2/authorize?{urlencode(q)}")


@app.route("/login")
def login():
    return discord_auth("identify guilds")


@app.route("/invite")
def invite():
    # Add the bot to a server AND log the user in; /callback then opens the dashboard.
    extra = {"permissions": os.environ["BOT_PERMISSIONS"]} if os.getenv("BOT_PERMISSIONS") else {}
    return discord_auth("bot applications.commands identify guilds", extra)


@app.route("/callback")
def callback():
    if request.args.get("error"):
        return redirect("/")
    if not request.args.get("code") or request.args.get("state") != session.get("state"):
        return "Login failed: your session expired or cookies are blocked. Go back to the home page and try again.", 400
    t = requests.post(f"{API}/oauth2/token", timeout=10, auth=(CLIENT_ID, CLIENT_SECRET), data={
        "grant_type": "authorization_code", "code": request.args["code"], "redirect_uri": REDIRECT_URI})
    if t.status_code != 200:
        return f"Login failed: Discord replied {t.status_code} {t.text[:200]}", 400
    token = t.json()["access_token"]
    me = requests.get(f"{API}/users/@me", headers={"Authorization": f"Bearer {token}"}, timeout=10).json()
    sid = secrets.token_urlsafe(24)
    data = {"user": {"id": me["id"], "name": me.get("global_name") or me["username"]},
            "token": token, "csrf": secrets.token_urlsafe(16)}
    kv_set(f"sess:{sid}", json.dumps(data), 604800)
    session.clear()
    session["sid"] = sid
    return redirect("/dashboard")


@app.route("/logout")
def logout():
    if session.get("sid"):
        kv_del(f"sess:{session['sid']}")
    session.clear()
    return redirect("/")


@app.route("/api/me")
@api
def me():
    return jsonify(user=g.s["user"], csrf=g.s["csrf"])


@app.route("/api/guilds")
@api
def guilds():
    return jsonify([{"id": i["id"], "name": i["name"]} for i in manageable()])


@app.route("/api/guild/<gid>", methods=["GET", "POST"])
@api
def guild(gid):
    require_guild(gid)
    if request.method == "POST":
        check_csrf()
        kv_set(f"guild:{gid}", json.dumps(clean(request.get_json(silent=True))))
        return jsonify(ok=True)
    channels = guild_channels(gid)
    if channels is None:
        invite_url = "https://discord.com/oauth2/authorize?" + urlencode({
            "client_id": CLIENT_ID, "scope": "bot applications.commands", "guild_id": gid,
            "disable_guild_select": "true"})
        return jsonify(bot_missing=True, invite=invite_url)
    x = requests.get(f"{API}/guilds/{gid}/roles", headers=BOT, timeout=10)
    roles = [{"id": i["id"], "name": i["name"]} for i in (x.json() if x.status_code == 200 else [])
             if i["name"] != "@everyone" and not i.get("managed")]
    raw = kv_get(f"guild:{gid}")
    return jsonify(settings=json.loads(raw) if raw else {}, channels=channels, roles=roles)


@app.route("/api/guild/<gid>/embed", methods=["POST"])
@api
def send_embed(gid):
    require_guild(gid)
    check_csrf()
    d = request.get_json(silent=True) or {}
    if d.get("channel") not in {c["id"] for c in (guild_channels(gid) or [])}:
        return jsonify(ok=False), 400
    title, desc = str(d.get("title", ""))[:256], str(d.get("description", ""))[:4096]
    if not title.strip() and not desc.strip():
        return jsonify(ok=False), 400
    try:
        color = int(str(d.get("color", "#ffffff")).lstrip("#"), 16)
    except ValueError:
        color = 0xFFFFFF
    e = {"title": title, "description": desc, "color": color}
    if str(d.get("footer", "")).strip():
        e["footer"] = {"text": str(d["footer"])[:2048]}
    if str(d.get("image", "")).startswith("https://"):
        e["image"] = {"url": d["image"]}
    x = requests.post(f"{API}/channels/{d['channel']}/messages", headers=BOT, json={"embeds": [e]}, timeout=10)
    return jsonify(ok=x.status_code == 200), (200 if x.status_code == 200 else 502)

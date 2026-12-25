import os, json, secrets
from functools import wraps
from urllib.parse import urlencode

import requests
from flask import Flask, jsonify, redirect, request, session, abort, g

CLIENT_ID = os.environ["DISCORD_CLIENT_ID"]
CLIENT_SECRET = os.environ["DISCORD_CLIENT_SECRET"]
BOT_TOKEN = os.environ["DISCORD_BOT_TOKEN"]
REDIRECT_URI = os.environ["REDIRECT_URI"]  # https://avyon-dash.vercel.app/callback
REDIS_URL = os.environ["UPSTASH_REDIS_REST_URL"]
REDIS_TOKEN = os.environ["UPSTASH_REDIS_REST_TOKEN"]
API = "https://discord.com/api/v10"
BOT = {"Authorization": f"Bot {BOT_TOKEN}"}

app = Flask(__name__, static_folder=None)
app.secret_key = os.environ["SECRET_KEY"]
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax",
                  SESSION_COOKIE_SECURE=REDIRECT_URI.startswith("https"))


def r(*cmd):
    """Run one Redis command on Upstash over REST."""
    resp = requests.post(REDIS_URL, headers={"Authorization": f"Bearer {REDIS_TOKEN}"},
                         json=[str(c) for c in cmd], timeout=8).json()
    if "error" in resp:
        raise RuntimeError(resp["error"])
    return resp.get("result")


def api(f):
    @wraps(f)
    def w(*a, **k):
        sid = session.get("sid")
        raw = r("GET", f"sess:{sid}") if sid else None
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
    # Add the bot to a server AND log the user in, then /callback sends them to the dashboard.
    extra = {"permissions": os.environ["BOT_PERMISSIONS"]} if os.getenv("BOT_PERMISSIONS") else {}
    return discord_auth("bot applications.commands identify guilds", extra)


@app.route("/callback")
def callback():
    if request.args.get("error"):
        return redirect("/")
    if not request.args.get("code") or request.args.get("state") != session.get("state"):
        abort(400)
    t = requests.post(f"{API}/oauth2/token", timeout=10, auth=(CLIENT_ID, CLIENT_SECRET), data={
        "grant_type": "authorization_code", "code": request.args["code"], "redirect_uri": REDIRECT_URI})
    if t.status_code != 200:
        abort(400)
    token = t.json()["access_token"]
    me = requests.get(f"{API}/users/@me", headers={"Authorization": f"Bearer {token}"}, timeout=10).json()
    sid = secrets.token_urlsafe(24)
    data = {"user": {"id": me["id"], "name": me.get("global_name") or me["username"]},
            "token": token, "csrf": secrets.token_urlsafe(16)}
    r("SET", f"sess:{sid}", json.dumps(data), "EX", 604800)
    session.clear()
    session["sid"] = sid
    return redirect("/dashboard")


@app.route("/logout")
def logout():
    if session.get("sid"):
        r("DEL", f"sess:{session['sid']}")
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
        r("SET", f"guild:{gid}", json.dumps(clean(request.get_json(silent=True))))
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
    raw = r("GET", f"guild:{gid}")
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
        e["image"] = {"url": d["image"]
    x = requests.post(f"{API}/channels/{d['channel']}/messages", headers=BOT, json={"embeds": [e]}, timeout=10)
    return jsonify(ok=x.status_code == 200), (200 if x.status_code == 200 else 502)
  @app.route("/api/health")
def health():
    names = ["DISCORD_CLIENT_ID", "DISCORD_CLIENT_SECRET", "DISCORD_BOT_TOKEN", "REDIRECT_URI",
             "SECRET_KEY", "UPSTASH_REDIS_REST_URL", "UPSTASH_REDIS_REST_TOKEN"]
    out = {n: bool(os.getenv(n)) for n in names}
    try:
        out["redis"] = r("PING")
    except Exception as e:
        out["redis"] = "error: " + type(e).__name__
    return jsonify(out)

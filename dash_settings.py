"""Goes next to your BOT (not in the Vercel repo). Reads what the dashboard saved in Upstash.

Bot env vars needed: UPSTASH_REDIS_REST_URL, UPSTASH_REDIS_REST_TOKEN

    from dash_settings import get, on, num, chan

    s = await get(message.guild.id)
    if on(s, "AutoMod|Enable AutoMod") and on(s, "AutoMod|Block links"): ...
    log = chan(s, "Logging|Log channel")            # channel id or None
    xp = num(s, "Leaderboard|XP per message", 10)

Welcomer keys: "W|on", "Welcomer|Channel", "W|mt" (message on), "W|m" (text),
"W|et" (embed on), "WEt" title, "WEd" description, "WEc" color, "WEi" image, "WEf" footer.
Role/channel values are IDs (strings); empty means "None".
Results are cached for 60 seconds to stay inside Upstash's free limits.
"""
import json, os, time
import aiohttp

URL = os.environ["UPSTASH_REDIS_REST_URL"]
TOKEN = os.environ["UPSTASH_REDIS_REST_TOKEN"]
_cache = {}


async def get(guild_id, ttl=60):
    key = str(guild_id)
    hit = _cache.get(key)
    if hit and time.time() - hit[0] < ttl:
        return hit[1]
    data = hit[1] if hit else {}
    try:
        async with aiohttp.ClientSession() as http:
            async with http.post(URL, json=["GET", f"guild:{key}"], timeout=aiohttp.ClientTimeout(total=6),
                                 headers={"Authorization": f"Bearer {TOKEN}"}) as resp:
                raw = (await resp.json()).get("result")
        data = json.loads(raw) if raw else {}
    except Exception:
        pass  # keep the last known settings if Upstash is unreachable
    _cache[key] = (time.time(), data)
    return data


def on(s, key, default=False):
    v = s.get(key, default)
    return v is True or v == "true"


def num(s, key, default=0):
    try:
        return int(float(s.get(key, default)))
    except (TypeError, ValueError):
        return default


def chan(s, key):
    v = s.get(key)
    return int(v) if v else None

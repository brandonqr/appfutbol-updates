#!/usr/bin/env python3
"""Daily probe of the sports providers. Writes a public manifest.json without secrets.

Standard library + the `openssl` CLI only. Every decoding parameter comes from the
private probe config (--local-config or PROVIDER_PROBE_CONFIG_JSON); none lives here.
"""
import argparse
import base64
import binascii
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

UA = ("Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 (KHTML, like Gecko) "
      "Chrome/147.0.0.0 Mobile Safari/537.36")
VOLTRA_URL = "https://api.voltra.tv/voltranewv9.json"

VOLTRA_FALLBACK = [
    {"id": i, "name": name, "origin": origin, "api_url": api, "enabled": True,
     "headers": {}, "referer": origin + "/", "display_order": i}
    for i, name, origin, api in (
        (1, "Streamed", "https://streamed.pk", "https://streamed.pk"),
        (2, "PPV", "https://ppv.st", "https://api.ppv.st/api"),
        (3, "StreamFree", "https://streamfree.top", "https://streamfree.top"),
        (4, "Tim Streams", "https://timstreams.st", "https://timstreams.st/api/live-upcoming"),
        (5, "Hoofoot", "https://hoofoot.ru", "https://hoofoot.ru/api/matches"),
        (6, "Fawa News", "http://www.fawanews.news", "https://fawanews.news/api/matches"),
    )
]

APP_UPDATE = {
    "version_code": 324, "version_name": "3.1.0", "min_version_code": 324, "force": False,
    "apk_url": "", "apk_sha256": "",
    "changelog": "Actualizador propio diario, enlaces reparados (PlayZ, TFlix y dominios "
                 "actualizados) y priorización de señales activas.",
}

BLOCKED_HOSTS = ["no.link", "error.com", "error_pro.com"]
BASE_PREFERRED = [
    "live.msnetworks.net", "103.209.196.22", "drk6xq0vhn.gpcdn.net",
    "26hrwgorfcmh.windows-devs.top", "103.16.24.4", "swapnofilx.duckdns.org",
    "file.genoads.com", "fastly.live.brightcove.com", "tflix.vip",
]
BASE_DEPRIORITIZED = [
    "tencent-cdn.tapmad.com", "bl.rutube.ru", "jcevents.hotstar.com", "livetv.hotstar.com",
    "in-mc-vod.fancode.com", "seriealeague.akamaized.net", "navidrome.fromthyheart.site",
    "amssandbrix.sandbrix.live", "chatgpt.hereisman.net", "193.47.62.44", "spchx.bondsplive.site",
]

FORBIDDEN_FIELDS = {"key", "iv", "wrapped_iv", "native_key", "native_iv", "native_wrapped_iv",
                    "lora", "config_url", "request_token", "certificate_sha256", "app_id",
                    "alphabet_from", "alphabet_to"}
FORBIDDEN_PATTERNS = ("AIza", "firebaseremoteconfig", "?key=", "ghp_", "github_pat_")
SENSITIVE_FIELDS = FORBIDDEN_FIELDS | {"codec", "getdata_token"}

# Frozen public contract: nothing outside these names and value types is ever published.
def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)  # bool is a subclass of int


def _is_str(value):
    return isinstance(value, str)


def _is_bool(value):
    return isinstance(value, bool)


def _is_str_list(value):
    return isinstance(value, list) and all(map(_is_str, value))


def _is_str_dict(value):
    return isinstance(value, dict) and _is_str_list(list(value)) and _is_str_list(list(value.values()))


def _is_utc_time(value):
    try:
        datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    except (TypeError, ValueError):
        return False
    return True


ROOT_TYPES = {"schema_version": lambda v: _is_int(v) and v == 1, "generated_at": _is_utc_time,
              "ttl_seconds": lambda v: _is_int(v) and v > 0,
              # containers are checked field by field below
              "app_update": None, "voltra_sources": None, "alternative_overrides": None,
              "stream_rules": None}
APP_UPDATE_TYPES = {"version_code": _is_int, "version_name": _is_str, "min_version_code": _is_int,
                    "force": _is_bool, "apk_url": _is_str, "apk_sha256": _is_str, "changelog": _is_str}
ITEM_TYPES = {
    "voltra_sources": {"id": _is_int, "name": _is_str, "origin": _is_str, "api_url": _is_str,
                       "enabled": _is_bool, "healthy": _is_bool, "headers": _is_str_dict,
                       "referer": _is_str, "display_order": _is_int, "event_count": _is_int,
                       "reason": _is_str},
    "alternative_overrides": {"id": _is_int, "name": _is_str, "enabled": _is_bool, "healthy": _is_bool,
                              "api_url": _is_str, "base_url": _is_str, "startup_urls": _is_str_list,
                              "backup_apis": _is_str_list, "event_count": _is_int, "reason": _is_str},
}
STREAM_RULE_TYPES = dict.fromkeys(("preferred_hosts", "deprioritized_hosts", "blocked_hosts"), _is_str_list)


class FetchError(Exception):
    """Carries only a reason code, never a URL."""

    @property
    def responded(self):
        return str(self).startswith("http_")


def http(url, headers=None, data=None, timeout=10, limit=6_000_000):
    """Return (body bytes, content type). Raises FetchError."""
    if not str(url).startswith(("http://", "https://")):
        raise FetchError("invalid_url")
    request = urllib.request.Request(url, data=data, headers={"User-Agent": UA, "Accept": "*/*",
                                                              **(headers or {})})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.read(limit), response.headers.get("Content-Type", "")
    except urllib.error.HTTPError as error:
        raise FetchError("http_%d" % error.code) from None
    except Exception as error:  # DNS, TLS, reset, timeout, malformed response
        reason = getattr(error, "reason", error)
        dns = "Name or service" in str(reason) or "nodename nor servname" in str(reason)
        raise FetchError("dns" if dns else "network") from None


def get_text(url, headers=None, timeout=10):
    return http(url, headers=headers, timeout=timeout)[0].decode("utf-8", "replace")


# ---------------------------------------------------------------- codecs

def swap(s):
    return "".join(s[i:i + 2][::-1] for i in range(0, len(s), 2))


def b64(s):
    """Lenient, like android.util.Base64: ignores anything outside the alphabet."""
    s = re.sub(r"[^A-Za-z0-9+/]", "", s.replace("-", "+").replace("_", "/"))
    if len(s) % 4 == 1:
        raise ValueError("bad base64")
    return base64.b64decode(s + "=" * (-len(s) % 4))


def b64_text(s):
    return b64(s).decode("utf-8", "replace")


def aes(data, key, iv, nopad=False):
    key, iv = key.encode(), iv.encode()
    command = ["openssl", "enc", "-d", "-aes-%d-cbc" % (len(key) * 8), "-K", key.hex(), "-iv", iv.hex()]
    result = subprocess.run(command + (["-nopad"] if nopad else []), input=data, capture_output=True)
    if result.returncode:
        raise ValueError("decrypt failed")
    return result.stdout


def parse_json(text):
    text = text.strip()
    if not text.startswith(("{", "[")):
        raise ValueError("not json")
    return json.loads(text, strict=False)


def decode(body, cfg):
    """Port of Alternatives.decode."""
    body = body.strip()
    if body.startswith(("{", "[")):
        return parse_json(body)
    if "native_key" in cfg:
        native = {k: v for k, v in cfg.items()
                  if k not in ("native_key", "alphabet_from", "alphabet_to", "outer_decode", "reverse")}
        native.update(key=cfg["native_key"], iv=cfg.get("native_iv", ""),
                      wrapped_iv=cfg.get("native_wrapped_iv", ""))
        try:
            return decode(body, native)
        except ValueError:
            pass
    source, target = cfg.get("alphabet_from", ""), cfg.get("alphabet_to", "")
    if source:
        if len(source) != len(target):
            raise ValueError("bad alphabet")
        body = body.translate(str.maketrans(source, target))
    if cfg.get("outer_decode"):
        body = b64_text(body)
    if cfg.get("reverse"):
        body = body[::-1]
    for mode, name in enumerate(("iv", "wrapped_iv")):
        iv = cfg.get(name, "")
        if len(iv) != 16:
            continue
        try:
            encoded = swap(b64_text(body))[::-1] if mode else body
            return parse_json(aes(b64(encoded), cfg["key"], iv).decode("utf-8"))
        except (ValueError, KeyError, binascii.Error):
            pass
    raise ValueError("unknown format")


def decode_playz(body, cfg):
    """New PlayZ outer layer, falling back to the previous format."""
    try:
        return decode(b64_text(swap(body.strip()[::-1]))[:-5], cfg)
    except ValueError:
        return decode(body, cfg)


def codec(cfg):
    value = cfg.get("codec")
    if not value:
        raise SystemExit("error: probe config lacks codec parameters for provider %s; "
                         "build it with --export-probe-config" % cfg.get("id"))
    return value


def envelope_decrypt(wrapped, params):
    if not wrapped.endswith("abcdefghijklmnop"):
        raise ValueError("unknown format")
    return aes(b64(wrapped[:-16]), params["catalog_key"], params["catalog_iv"]).decode("utf-8")


def cricfy_catalog(body, params):
    """Cricfy.decode: base64, swap, reverse, AES, swap, reverse, base64."""
    body = body.strip()
    if body.startswith("["):
        return parse_json(body)
    plain = envelope_decrypt(swap(b64_text(body))[::-1], params)
    return parse_json(b64_text(swap(plain)[::-1]))


def sportzfy_catalog(body, params):
    """Sportzfy.decode: swap, reverse, base64, AES, swap, reverse, base64."""
    plain = envelope_decrypt(b64_text(swap(body.strip())[::-1]), params)
    return parse_json(b64_text(swap(plain)[::-1]))


def cricfy_startup(body, params):
    body = body.strip()
    if body.startswith("{"):
        return parse_json(body)
    if not body.startswith("cfj1:"):
        raise ValueError("unknown startup")
    a, b, d = params["startup_mask"]
    raw = b64(body[5:])
    out = bytearray(len(raw))
    for i, byte in enumerate(raw):
        j = i % 32
        v, r = b[(j * 3 + 1) % 11], j & 7
        mask = a[j % 12] ^ (((v << r) | (v >> (8 - r))) & 255) ^ d[(j * 5 + 2) % 13] ^ 90 ^ j
        out[len(raw) - 1 - i] = (byte ^ mask ^ ((i * 29 + 71) & 255)) & 255
    return parse_json(out.decode("utf-8"))


def obfuscate(s):
    return "".join("%02x" % (b ^ 90) for b in s.encode())


def playfy_derive(alphabet, seed):
    seed = seed.encode()
    pair = []
    for mode in (0, 1):
        h = 0x811c832a if mode else 0x811c9dc5
        for byte in seed:
            h = ((h ^ byte) * 0x1000193) & 0xffffffff
        out = ""
        for i in range(16):
            extra = (i * 7 if mode else i * 13) + seed[(i * 3 if mode else i) % len(seed)]
            h = ((h * (29 if mode else 31)) ^ extra) & 0xffffffff
            out += alphabet[h % len(alphabet)]
        pair.append(out)
    return pair


def playfy_decode(body, lora, params):
    envelope = parse_json(body)
    if "data" not in envelope:
        return envelope
    raw = b64(envelope["data"])
    for key, iv in [playfy_derive(lora or params["alphabet"], params["seed"]), params["fallback"]]:
        try:
            plain = aes(raw, key, iv, nopad=True)
            pad = plain[-1]
            if 0 < pad <= 16 and plain.endswith(bytes([pad]) * pad):
                plain = plain[:-pad]
            return parse_json(plain.decode("utf-8"))
        except (ValueError, IndexError):
            pass
    raise ValueError("unknown format")


# ---------------------------------------------------------------- catalogs

def clean(s):
    return str(s or "").replace("\\/", "/").replace("&amp;", "&").replace("&quot;", '"') \
        .replace("&#39;", "'").strip()


def parse_date(text, pattern):
    try:
        value = datetime.strptime(text.strip(), pattern)
    except (ValueError, AttributeError):
        return 0
    return (value if value.tzinfo else value.replace(tzinfo=timezone.utc)).timestamp()


def still_current(start, end, now):
    return not (end and end < now or not end and start and start + 86400 < now)


def current_events(rows, now):
    """Alternatives.parse filter. Returns live events first: [(live, row, event)]."""
    if not isinstance(rows, list):
        raise ValueError("unknown format")
    out = []
    for row in rows:
        try:
            event = row["event"]
            if not isinstance(event, dict):
                event = json.loads(event, strict=False)
            if event.get("visible", True) is False or not clean(event.get("links")):
                continue
            start, end = (parse_date("%s %s" % (clean(event.get(d)), event.get(t) or default),
                                     "%d/%m/%Y %H:%M:%S")
                          for d, t, default in (("date", "time", "00:00:00"),
                                                ("end_date", "end_time", "23:59:59")))
        except (KeyError, TypeError, ValueError, AttributeError):
            continue
        if still_current(start, end, now):
            out.append((bool(start and start <= now), row, event))
    return sorted(out, key=lambda item: not item[0])


SPORTS = ("table tennis", "aussie", "australian", "badminton", "cycling", "handball", "darts",
          "athletics", "soccer", "fútbol", "futbol", "basket", "nba", "tennis", "atp", "wta",
          "baseball", "mlb", "cricket", "racing", "motor", "motosport", "motogp", "formula",
          "rugby", "nfl", "american", "hockey", "nhl", "volley", "boxing", "mma",
          "martial arts", "wwe", "ufc", "golf", "football")


def is_sport(category):
    s = str(category).lower()
    return s == "f1" or any(word in s for word in SPORTS)


def playfy_events(root, now):
    out = []
    for channel in root["channels"]:
        event = channel.get("eventInfo")
        if str(channel.get("publish")) != "1" or not isinstance(event, dict):
            continue
        if not channel.get("id") or not is_sport(event.get("eventCat", channel.get("category", ""))):
            continue
        start, end = (parse_date(event.get(k, ""), "%Y/%m/%d %H:%M:%S %z") for k in ("startTime", "endTime"))
        if still_current(start, end, now):
            out.append((bool(start and start <= now), str(channel["id"])))
    return [i for _, i in sorted(out, key=lambda item: not item[0])]


def split_urls(value):
    """backup_apis: list, JSON text or separated string; scheme optional."""
    if isinstance(value, dict):
        value = list(value.values())
    if isinstance(value, list):
        return [url for item in value for url in split_urls(item)]
    out = []
    for part in re.split(r"[\s,;|\"'\[\]{}]+", str(value or "")):
        if re.match(r"https?://[^/]+\.", part):
            out.append(part)
        elif re.fullmatch(r"(?:[\w-]+\.)+[a-z]{2,}(?:/\S*)?", part, re.I):
            out.append("https://" + part)
    return out


def remote_entries(cfg, **extra):
    """Firebase Remote Config entries; {} when unavailable."""
    if not cfg.get("config_url"):
        return {}
    payload = {"appId": cfg.get("app_id"), "appInstanceId": "cW9ydHNBbHRlcm5hdGl2ZQ",
               "languageCode": "es", "countryCode": "ES", "platformVersion": "28",
               "sdkVersion": "22.1.2", **extra}
    try:
        body = http(cfg["config_url"], headers={"Content-Type": "application/json"},
                    data=json.dumps(payload).encode(), timeout=8)[0]
        return json.loads(body)["entries"]
    except (FetchError, ValueError, KeyError, TypeError):
        return {}


class Result:
    def __init__(self, cfg):
        self.entry = {"id": int(cfg["id"]), "name": cfg.get("name", ""), "enabled": False,
                      "healthy": False}
        self.responded = False
        self.signals = lambda: []  # lazy: raw [{link, api}] of a few current events
        self.secrets = []          # sensitive values discovered at runtime

    def fetch(self, url, timeout=10):
        try:
            text = get_text(url, timeout=timeout)
        except FetchError as error:
            self.responded = self.responded or error.responded
            raise
        self.responded = True
        return text

    def finish(self, count, reason=None):
        ok = reason is None and count > 0
        self.entry.update(enabled=ok, healthy=ok, event_count=count)
        if not ok:
            self.entry["reason"] = reason or "no_current_events"


def collect(items, fetch):
    """Signals of up to 3 events; failures of single events are ignored."""
    out = []
    for item in items[:3]:
        try:
            out += [x for x in fetch(item) if isinstance(x, dict)]
        except (FetchError, ValueError, KeyError, TypeError):
            pass
    return out


def join(base, path):
    return base.rstrip("/") + "/" + path


def probe_listing(result, cfg, now, entries):
    """Providers 101-106 and 110."""
    pid = result.entry["id"]
    base = entries.get("api_url") or cfg.get("api_url", "")
    if pid == 104 and entries.get("base_url"):
        base = entries["base_url"].rstrip("/") + "/"
    bases = [base]
    if pid == 103:
        bases += split_urls(entries.get("backup_apis")) or split_urls(cfg.get("backup_apis"))
    bases = [b for b in dict.fromkeys(bases) if str(b).startswith(("http://", "https://"))]
    result.entry["api_url"] = base

    def load(url):
        text = result.fetch(url)
        if pid == 110:
            return sportzfy_catalog(text, codec(cfg))
        return decode_playz(text, cfg) if pid == 103 else decode(text, cfg)

    count, reason, events = 0, "no_api_url", []
    for candidate in bases:
        try:
            found = current_events(load(join(candidate, "v2/events.txt" if pid == 110 else "events.txt")), now)
        except (FetchError, ValueError) as error:
            reason = str(error) if isinstance(error, FetchError) else "decode_failed"
            continue
        count, reason, events = len(found), None, found
        result.entry["api_url"] = candidate
        if count:
            break
    backups = [b for b in bases if b != result.entry["api_url"]]
    if pid == 103 and backups:
        result.entry["backup_apis"] = backups
    result.finish(count, reason)

    if pid == 110:
        result.signals = lambda: collect(events, lambda e: json.loads(e[1]["links"], strict=False))
    else:
        api = result.entry["api_url"]
        result.signals = lambda: collect(
            events, lambda e: load(urllib.parse.urljoin(api, clean(e[2]["links"]))))


def probe_cricfy(result, cfg, now):
    params, settings, reason = codec(cfg), None, "startup_unavailable"
    if cfg.get("startup_urls"):
        result.entry["startup_urls"] = cfg["startup_urls"]
    for url in cfg.get("startup_urls", []):
        try:
            data = cricfy_startup(result.fetch(url, timeout=8), params)
            if data.get("enabled", True) and str(data.get("api_url", "")).startswith("http"):
                settings = data
                break
            reason = "provider_disabled"
        except (FetchError, ValueError) as error:
            reason = str(error) if isinstance(error, FetchError) else "decode_failed"
    if not settings:
        return result.finish(0, reason)
    base = result.entry["api_url"] = settings["api_url"]
    path = settings.get("events_path") or "events.txt"
    if str(settings.get("Mode", "")).lower() == "genz":
        prefix = settings.get("getdata_path_prefix", "v2/")
        if not path.startswith(prefix):
            path = prefix + path
        token = settings.get("getdata_token") or cfg.get("request_token", "")
        result.secrets.append(token)
        url = "%s?key=%s&hmac=%s" % (
            urllib.parse.urljoin(base, settings.get("getdata_endpoint") or "getData.php"),
            obfuscate(path), obfuscate("%d|%s" % (now, token)))
    else:
        url = urllib.parse.urljoin(base, path)
    try:
        rows = cricfy_catalog(result.fetch(url), params)
        events = current_events(rows, now)
    except (FetchError, ValueError) as error:
        return result.finish(0, str(error) if isinstance(error, FetchError) else "decode_failed")
    result.finish(len(events))
    result.signals = lambda: collect(events, lambda e: json.loads(e[1]["links"], strict=False))


def probe_playfy(result, cfg, now):
    params = codec(cfg)
    entries = remote_entries(cfg, appVersion="1.7", appBuild="7", packageName="com.playfy.tv")
    base = entries.get("baseUrl") or cfg.get("baseUrl") or cfg.get("api_url", "")
    lora = entries.get("lora") or cfg.get("lora", "")  # memory only
    result.secrets.append(lora)
    result.entry.update(base_url=base, api_url=base)

    def load(path):
        return playfy_decode(result.fetch(join(base, path)), lora, params)

    try:
        ids = playfy_events(load("cats/live-events.json"), now)
    except (FetchError, ValueError, KeyError, TypeError) as error:
        return result.finish(0, str(error) if isinstance(error, FetchError) else "decode_failed")
    result.finish(len(ids))
    result.signals = lambda: collect(ids, lambda i: load("channels/%s.json" % i))


def probe_sportzx(result, cfg, entries):
    base = result.entry["api_url"] = entries.get("api_url") or cfg.get("api_url", "")
    try:
        version = b64(json.loads(result.fetch(join(base, "events.json")))["data"])[0]
    except (FetchError, ValueError, KeyError, TypeError, IndexError) as error:
        return result.finish(0, str(error) if isinstance(error, FetchError) else "decode_failed")
    if version != 3:
        result.finish(0, "v%d_cipher_unsupported" % version)
    else:  # the app can read V3; this script does not decrypt it
        result.entry.update(enabled=True, healthy=True, reason="v3_catalog_not_counted")


def probe_alternative(cfg, now):
    result = Result(cfg)
    pid = result.entry["id"]
    if pid == 107:
        probe_cricfy(result, cfg, now)
    elif pid == 108:
        probe_playfy(result, cfg, now)
    else:
        entries = remote_entries(cfg)
        if pid == 109:
            probe_sportzx(result, cfg, entries)
        else:
            probe_listing(result, cfg, now, entries)
    result.entry = {k: v for k, v in result.entry.items() if v not in ("", [], None)}
    return result


# ---------------------------------------------------------------- Voltra

def load_voltra(fallback_path):
    try:
        return json.loads(get_text(VOLTRA_URL))["config"]["servers"]["sports"]
    except (FetchError, ValueError, KeyError, TypeError):
        pass
    if fallback_path:
        with open(fallback_path, encoding="utf-8") as handle:
            return json.load(handle)
    return VOLTRA_FALLBACK


def voltra_count(pid, body, params):
    """Number of catalog entries, or None when it is encrypted and no key is configured."""
    root = parse_json(body)
    if pid == 5 and isinstance(root, dict) and "encrypted" in root:
        if not params.get("catalog_key"):
            return None
        key = params["catalog_key"].encode()
        data = b64(root["encrypted"])
        out = subprocess.run(["openssl", "enc", "-d", "-aes-%d-cbc" % (len(key) * 8), "-K", key.hex(),
                              "-iv", root["iv"]], input=data, capture_output=True)
        if out.returncode:
            raise ValueError("decrypt failed")
        root = parse_json(out.stdout.decode("utf-8"))
    if pid in (1, 6):
        entries = root
    else:
        entries = root["events" if pid in (4, 5) else "streams"]
    if not isinstance(entries, list):
        raise ValueError("unknown format")
    if pid == 2:
        return sum(len(group.get("streams") or []) for group in entries if isinstance(group, dict))
    return len(entries)


def probe_voltra_source(source, params):
    pid = int(source["id"])
    out = {"id": pid, "name": source.get("name", ""), "origin": source.get("origin", ""),
           "api_url": source.get("api_url", ""), "enabled": False, "healthy": False,
           "headers": source.get("headers") or {}, "referer": source.get("referer", ""),
           "display_order": int(source.get("display_order") or pid), "event_count": 0, "reason": ""}
    url = out["api_url"].rstrip("/") + {1: "/api/matches/all-today", 2: "/streams", 3: "/v1/streams"}.get(pid, "") \
        if pid <= 3 else out["api_url"]
    headers = dict(out["headers"])
    for name, field in (("Referer", "referer"), ("Origin", "origin")):
        if str(source.get(field, "")).startswith("http"):
            headers.setdefault(name, source[field])
    try:
        count = voltra_count(pid, get_text(url, headers=headers), params)
    except FetchError as error:
        out["reason"] = str(error) if error.responded else "network_or_isp_blocked"
    except (ValueError, KeyError, TypeError, AttributeError):
        out["reason"] = "invalid_response"
    else:
        if count == 0:
            out["reason"] = "no_current_events"
        else:
            out.update(enabled=True, healthy=True, event_count=count or 0,
                       reason="" if count else "encrypted_catalog_not_counted")
    return out


def probe_voltra(sources, params):
    with ThreadPoolExecutor(6) as pool:
        return list(pool.map(lambda s: probe_voltra_source(s, params if int(s["id"]) == 5 else {}), sources))


# ---------------------------------------------------------------- stream hosts

def signal_target(signal):
    """(url, headers) for a playable, non-DRM signal; None otherwise."""
    if re.fullmatch(r"(?i)[0-9a-f]{32}:[0-9a-f]{32}", str(signal.get("api", ""))):
        return None
    link = clean(signal.get("link")) or clean(signal.get("webLink"))
    url, _, extra = link.partition("|")
    host = urllib.parse.urlsplit(url).hostname if url.startswith(("http://", "https://")) else None
    if not host or host in BLOCKED_HOSTS:
        return None
    names = {"user-agent": "User-Agent", "referer": "Referer", "origin": "Origin", "cookie": "Cookie"}
    headers = {names[k.lower()]: v for k, _, v in (p.partition("=") for p in extra.split("&"))
               if k.lower() in names and v}
    return url, headers


def check_stream(url, headers):
    """'ok' video bytes, 'bad' 403/404/DNS, 'unknown' anything else."""
    try:
        for _ in range(3):  # master playlist -> variant -> segment
            body, content_type = http(url, headers=headers, timeout=6, limit=65536)
            if not body.lstrip().startswith(b"#EXTM3U"):
                video = body[:1] == b"G" or body[4:8] in (b"ftyp", b"styp", b"moof") or b"<MPD" in body[:512] \
                    or content_type.startswith("video/")
                return "ok" if video else "unknown"
            lines = [line.strip() for line in body.decode("utf-8", "replace").splitlines()]
            following = next((line for line in lines if line and not line.startswith("#")), None)
            if not following:
                return "unknown"
            url = urllib.parse.urljoin(url, following)
        return "ok"  # nested playlists answered
    except FetchError as error:
        return "bad" if str(error) in ("http_403", "http_404", "dns") else "unknown"
    except ValueError:
        return "unknown"


def sample_streams(results, budget=50):
    deadline = time.monotonic() + budget
    observed = {}

    def targets(result):
        if time.monotonic() >= deadline:
            return []
        found = [t for t in map(signal_target, result.signals()) if t]
        return list({t[0]: t for t in found}.values())[:5]

    def check(target):
        if time.monotonic() < deadline:
            host = urllib.parse.urlsplit(target[0]).hostname
            observed.setdefault(host, set()).add(check_stream(*target))

    with ThreadPoolExecutor(12) as pool:
        all_targets = [t for found in pool.map(targets, [r for r in results if r.entry["healthy"]]) for t in found]
        list(pool.map(check, all_targets))
    return observed


def build_stream_rules(observed):
    preferred, deprioritized = list(BASE_PREFERRED), list(BASE_DEPRIORITIZED)
    for host, states in observed.items():
        evidence = states - {"unknown"}
        if not evidence:
            continue
        for hosts in (preferred, deprioritized):
            if host in hosts:
                hosts.remove(host)
        if evidence == {"ok"}:
            preferred.append(host)
        elif evidence == {"bad"}:
            deprioritized.append(host)
    return {"preferred_hosts": preferred, "deprioritized_hosts": deprioritized,
            "blocked_hosts": list(BLOCKED_HOSTS)}


# ---------------------------------------------------------------- guard and output

def sensitive_values(node, inside=False):
    if isinstance(node, dict):
        for name, value in node.items():
            yield from sensitive_values(value, inside or name in SENSITIVE_FIELDS)
    elif isinstance(node, list):
        for value in node:
            yield from sensitive_values(value, inside)
    elif isinstance(node, str):
        if inside:
            yield node
        # API keys embedded in URLs
        yield from re.findall(r"[?&]key=([^&#\s]+)", node)


def check_fields(node, types, level):
    if not isinstance(node, dict):
        raise ValueError("%s must be an object" % level)
    for name, value in node.items():
        if name not in types:
            raise ValueError("unknown field in %s: %s" % (level, name))
        if types[name] and not types[name](value):
            raise ValueError("wrong type in %s: %s" % (level, name))


def check_allowlist(manifest):
    check_fields(manifest, ROOT_TYPES, "root")
    for level, types in (("app_update", APP_UPDATE_TYPES), ("stream_rules", STREAM_RULE_TYPES)):
        if level in manifest:
            check_fields(manifest[level], types, level)
    for level, types in ITEM_TYPES.items():
        if level in manifest:
            if not isinstance(manifest[level], list):
                raise ValueError("%s must be a list" % level)
            for item in manifest[level]:
                check_fields(item, types, level)


def validate_manifest_safe(manifest, probe_config=None, extra_secrets=()):
    """Raise ValueError (without echoing the secret) if anything private would be published."""
    def walk(node):
        if isinstance(node, dict):
            for name, value in node.items():
                if str(name).lower() in FORBIDDEN_FIELDS:
                    raise ValueError("forbidden field name: %s" % name)
                walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)

    walk(manifest)
    text = json.dumps(manifest, ensure_ascii=False)
    for pattern in FORBIDDEN_PATTERNS:
        if pattern.lower() in text.lower():
            raise ValueError("forbidden pattern: %s" % pattern)
    for value in [*sensitive_values(probe_config), *extra_secrets]:
        if len(value) >= 8 and (value in text or json.dumps(value)[1:-1] in text):
            raise ValueError("a private probe config value would be published")
    check_allowlist(manifest)


def check_schema(manifest):
    for name, kind in (("schema_version", int), ("generated_at", str), ("ttl_seconds", int),
                       ("app_update", dict), ("voltra_sources", list),
                       ("alternative_overrides", list), ("stream_rules", dict)):
        if not isinstance(manifest.get(name), kind):
            raise ValueError("schema: %s missing or wrong type" % name)
    if manifest["schema_version"] != 1:
        raise ValueError("schema: unsupported version")


def write_manifest(path, manifest, probe_config=None, extra_secrets=()):
    validate_manifest_safe(manifest, probe_config, extra_secrets)
    temporary = path + ".tmp"
    with open(temporary, "w", encoding="utf-8") as handle:
        json.dump(manifest, handle, ensure_ascii=False, indent=2)
        handle.write("\n")
    os.replace(temporary, path)


def read_previous(path):
    try:
        with open(path, encoding="utf-8") as handle:
            manifest = json.load(handle)
        check_schema(manifest)
        return manifest
    except (OSError, ValueError, AttributeError):
        return None


# ---------------------------------------------------------------- probe config

def java_codecs(directory):
    """Read the codec constants from the app sources, so they never live in this repo."""
    def source(name):
        with open(os.path.join(directory, name + ".java"), encoding="utf-8") as handle:
            return handle.read()

    def literal(cls, text):
        return re.search(cls + r'\("([^"]+)"', text).group(1)

    def specs(text):
        return literal("SecretKeySpec", text), literal("IvParameterSpec", text)

    cricfy, sportzfy, playfy, voltra = map(source, ("Cricfy", "Sportzfy", "Playfy", "Voltra"))
    mask = re.search(r"int\[\] a=\{([\d,]+)\},b=\{([\d,]+)\},d=\{([\d,]+)\}", cricfy).groups()
    key, iv = specs(cricfy)
    codecs = {107: {"catalog_key": key, "catalog_iv": iv,
                    "startup_mask": [[int(n) for n in part.split(",")] for part in mask]}}
    key, iv = specs(sportzfy)
    codecs[110] = {"catalog_key": key, "catalog_iv": iv}
    codecs[108] = {
        "seed": re.search(r'byte\[\] seed="([^"]+)"', playfy).group(1),
        "fallback": list(re.search(r'\{pair,\{"([^"]+)","([^"]+)"\}\}', playfy).groups()),
        "alphabet": re.search(r'optString\("lora","([^"]+)"\)', playfy).group(1),
    }
    codecs[5] = {"catalog_key": literal("SecretKeySpec", voltra)}  # its IV travels with the data
    return codecs


def load_probe_config(path, java_dir=None):
    if path:
        with open(path, encoding="utf-8") as handle:
            config = json.load(handle)
        java_dir = java_dir or os.path.join(os.path.dirname(os.path.abspath(path)),
                                            "..", "ui", "src", "com", "rblive", "redesign")
    else:
        config = json.loads(os.environ.get("PROVIDER_PROBE_CONFIG_JSON", "").strip() or "[]")
    if path and os.path.isdir(java_dir):
        codecs = java_codecs(java_dir)
        by_id = {int(entry["id"]): entry for entry in config}
        for pid, params in codecs.items():
            if pid not in by_id and pid == 5:
                config.append({"id": 5, "codec": params})
            elif pid in by_id:
                by_id[pid].setdefault("codec", params)
    return config


# ---------------------------------------------------------------- main

def build(args, probe_config, previous):
    now = int(time.time())
    by_id = {int(entry["id"]): entry for entry in probe_config}
    alternatives = [entry for pid, entry in sorted(by_id.items()) if pid >= 101]
    for entry in alternatives:
        if int(entry["id"]) in (107, 108, 110):
            codec(entry)
    voltra = probe_voltra(load_voltra(args.voltra_fallback), by_id.get(5, {}).get("codec", {}))
    with ThreadPoolExecutor(5) as pool:
        results = list(pool.map(lambda cfg: probe_alternative(cfg, now), alternatives))

    if previous and not args.allow_empty and not any(r.responded for r in results):
        raise RuntimeError("no alternative provider answered; previous manifest kept")

    app_update = {name: value for name, value in (previous["app_update"] if previous else APP_UPDATE).items()
                  if name in APP_UPDATE_TYPES}
    app_update.update({name: getattr(args, name) for name in APP_UPDATE
                       if getattr(args, name) is not None})
    manifest = {
        "schema_version": 1,
        "generated_at": datetime.fromtimestamp(now, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "ttl_seconds": 43200,
        "app_update": app_update,
        "voltra_sources": voltra,
        "alternative_overrides": [r.entry for r in results],
        "stream_rules": build_stream_rules(sample_streams(results)),
    }
    return manifest, [s for r in results for s in r.secrets]


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", default="manifest.json")
    parser.add_argument("--local-config", help="private provider config (else PROVIDER_PROBE_CONFIG_JSON)")
    parser.add_argument("--java-src", help="app sources holding the codec constants")
    parser.add_argument("--export-probe-config", metavar="PATH",
                        help="write the private CI secret JSON (never commit it) and exit")
    parser.add_argument("--voltra-fallback")
    parser.add_argument("--validate-only", metavar="MANIFEST")
    parser.add_argument("--allow-empty", action="store_true")
    parser.add_argument("--version-code", type=int)
    parser.add_argument("--version-name")
    parser.add_argument("--min-version-code", type=int)
    parser.add_argument("--force", action=argparse.BooleanOptionalAction)
    parser.add_argument("--apk-url")
    parser.add_argument("--apk-sha256")
    parser.add_argument("--changelog")
    args = parser.parse_args(argv)
    try:
        probe_config = load_probe_config(args.local_config, args.java_src)
        if args.export_probe_config:
            descriptor = os.open(args.export_probe_config, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
                json.dump(probe_config, handle, separators=(",", ":"))
            print("probe config exported (%d entries)" % len(probe_config))
            return 0
        if args.validate_only:
            with open(args.validate_only, encoding="utf-8") as handle:
                manifest = json.load(handle)
            validate_manifest_safe(manifest, probe_config)
            check_schema(manifest)
            print("valid: %s" % args.validate_only)
            return 0
        manifest, secrets = build(args, probe_config, read_previous(args.output))
        write_manifest(args.output, manifest, probe_config, secrets)
    except (OSError, ValueError, RuntimeError) as error:
        # JSONDecodeError messages carry positions, not content
        print("error: %s" % error, file=sys.stderr)
        return 1
    for kind in ("voltra_sources", "alternative_overrides"):
        for entry in manifest[kind]:
            print("%-4s %-16s healthy=%-5s events=%-4s %s" % (
                entry["id"], entry["name"], entry["healthy"], entry.get("event_count", 0),
                entry.get("reason", "")))
    rules = manifest["stream_rules"]
    print("hosts: %d preferred, %d deprioritized" % (
        len(rules["preferred_hosts"]), len(rules["deprioritized_hosts"])))
    print("written: %s" % args.output)
    return 0


if __name__ == "__main__":
    sys.exit(main())

import asyncio
import ipaddress
import json
import logging
import re
import ssl

import aiohttp

log = logging.getLogger("scavenger.probes")

EGRESS_HOST = "api.ipify.org"
EGRESS_PORT = 443  # every proxy catch must be able to carry HTTPS

# the LLM probe message; a gateway worth catching reacts to it (see
# _echoes_probe) instead of answering a canned greeting
PROBE_MESSAGE = "reply probe-ok"

# Admission control for LLM probes. Each one fans out to four HTTP requests
# (2 schemes x 2 API bases), so without a gate the shared HTTP pool turns
# into a queue: at high concurrency those requests waited far longer than
# their own timeouts and the LLM dimension silently stopped finding anything.
# With the gate, what waits is one cheap task per check instead of a pile of
# connection requests. Sized by LLM_CONCURRENCY (main.py derives it from the
# pool when unset: pool / 4, i.e. exactly the fan-out).
_llm_gate = None
_llm_gate_size = None


def llm_gate(cfg):
    """Semaphore bounding concurrent LLM probes (see LLM_CONCURRENCY)."""
    global _llm_gate, _llm_gate_size
    size = max(1, int(getattr(cfg, "llm_concurrency", 0) or 64))
    if _llm_gate is None or size != _llm_gate_size:
        _llm_gate = asyncio.Semaphore(size)
        _llm_gate_size = size
    return _llm_gate


# Why probes end the way they do, counted for the scanner's periodic line.
# Without this, "1.3M checks, 0 catches" cannot be told apart from "the host
# is dropping our packets" — refused=everything means the ranges are simply
# empty, connect_timeout=everything means the network or the box is in the way.
OUTCOMES = {}


def count(key):
    OUTCOMES[key] = OUTCOMES.get(key, 0) + 1


def top_outcomes(n=5):
    return ",".join(f"{k}={v}" for k, v in
                    sorted(OUTCOMES.items(), key=lambda kv: -kv[1])[:n])


async def _tcp_connect(ip, port, timeout):
    try:
        return await asyncio.wait_for(asyncio.open_connection(ip, port), timeout)
    except asyncio.TimeoutError:
        count("connect_timeout")
        raise
    except ConnectionRefusedError:
        count("refused")
        raise
    except OSError as e:
        count(f"os_err_{e.errno}")
        raise


async def _read_exact(reader, n, timeout):
    return await asyncio.wait_for(reader.readexactly(n), timeout)


async def _read_until_blank(reader, timeout):
    """Read until the end of an HTTP header block; return the headers.

    The total deadline bounds trickle servers that dribble bytes just
    under the per-chunk timeout — per-chunk caps alone would let them
    hold a worker for hours."""
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    buf = b""
    while b"\r\n\r\n" not in buf and len(buf) < 16384:
        left = deadline - loop.time()
        if left <= 0:
            break
        chunk = await asyncio.wait_for(reader.read(4096), left)
        if not chunk:
            break
        buf += chunk
    if b"\r\n\r\n" in buf:
        return buf.split(b"\r\n\r\n", 1)[0]
    return buf


async def _read_response(reader, timeout):
    """Read a small HTTP response; return (head, body).

    EOF must break the loop: a cleanly-FINing proxy makes read() return
    b"" instantly forever, which would spin here with no timeout firing.
    The total deadline covers trickle servers the same way."""
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    buf = b""
    while b"\r\n\r\n" not in buf and len(buf) < 16384:
        left = deadline - loop.time()
        if left <= 0:
            break
        chunk = await asyncio.wait_for(reader.read(4096), left)
        if not chunk:
            break
        buf += chunk
    if b"\r\n\r\n" not in buf:
        return buf, b""
    end = buf.index(b"\r\n\r\n") + 4
    while len(buf) <= end:
        left = deadline - loop.time()
        if left <= 0:
            break
        try:
            chunk = await asyncio.wait_for(reader.read(4096), min(1.0, left))
        except asyncio.TimeoutError:
            break
        if not chunk:
            break
        buf += chunk
    head, body = buf.split(b"\r\n\r\n", 1)
    return head, body


def _tls_context():
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


async def _upgrade_tls(reader, writer, timeout):
    """Upgrade an established proxy tunnel to TLS (cert-agnostic)."""
    await writer.start_tls(_tls_context(), server_hostname=EGRESS_HOST,
                           ssl_handshake_timeout=timeout)


def _is_ip(value):
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def _echoes_probe(text):
    """True when a reply actually reacts to PROBE_MESSAGE rather than being a
    canned greeting: compare with case, punctuation and spacing normalized so
    'Probe-OK.', 'probe_ok' and 'probe ok' all count."""
    return "probeok" in re.sub(r"[^a-z0-9]", "", text.lower())


async def _lookup_country(session, ip):
    """Country code of an egress IP; best-effort, "" when unknown.
    Two keyless HTTPS services, first valid 2-letter answer wins."""
    for url, key in (("https://ipwho.is/" + ip, "country_code"),
                     ("https://api.country.is/" + ip, "country")):
        try:
            async with session.get(
                    url, timeout=aiohttp.ClientTimeout(total=6)) as r:
                if r.status != 200:
                    continue
                data = json.loads(await r.content.read(8192))
                code = str((data or {}).get(key) or "").strip().upper()
                if len(code) == 2 and code.isalpha():
                    return code
        except Exception:
            continue
    return ""


async def probe_socks5(session, ip, port, cfg):
    """Anonymous SOCKS5: no-auth greeting, then CONNECT to the egress host over
    a real TLS handshake — the catch must actually be able to carry HTTPS."""
    try:
        reader, writer = await _tcp_connect(ip, port, cfg.connect_timeout)
    except (OSError, asyncio.TimeoutError):
        return None
    egress = ""
    try:
        writer.write(b"\x05\x01\x00")  # SOCKS5, 1 method, no-auth
        await writer.drain()
        greeting = await _read_exact(reader, 2, cfg.connect_timeout)
        if greeting[0] != 5 or greeting[1] != 0:
            return None
        # CONNECT to the egress host (domain form), then tunnel TLS through it
        host = EGRESS_HOST.encode()
        req = (b"\x05\x01\x00\x03" + bytes([len(host)]) + host
               + (EGRESS_PORT).to_bytes(2, "big"))
        writer.write(req)
        await writer.drain()
        head = await _read_exact(reader, 4, cfg.connect_timeout)
        if head[0] != 5 or head[1] != 0:
            return None
        atyp = head[3]
        if atyp == 1:      # IPv4
            await _read_exact(reader, 6, cfg.connect_timeout)
        elif atyp == 3:    # domain
            n = (await _read_exact(reader, 1, cfg.connect_timeout))[0]
            await _read_exact(reader, n + 2, cfg.connect_timeout)
        elif atyp == 4:    # IPv6
            await _read_exact(reader, 18, cfg.connect_timeout)
        else:
            return None
        await _upgrade_tls(reader, writer, cfg.probe_timeout)
        writer.write(b"GET / HTTP/1.1\r\nHost: " + EGRESS_HOST.encode()
                     + b"\r\nConnection: close\r\n\r\n")
        await writer.drain()
        _resp_head, body = await _read_response(reader, cfg.probe_timeout)
        egress = body.decode("utf-8", "replace").strip()
    except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError,
            ssl.SSLError, ConnectionError, RuntimeError):
        return None
    finally:
        # wait_closed can stall after a failed TLS upgrade (the peer never
        # speaks TLS, so the close never completes) — cap it so a dead
        # endpoint can't hold a worker
        try:
            writer.close()
            await asyncio.wait_for(writer.wait_closed(), 2.0)
        except Exception:
            pass
    if not _is_ip(egress):
        return None
    res = {"egress": egress}
    if cfg.geo_lookup:
        # out-of-band lookup from the scanner itself, not through the proxy
        country = await _lookup_country(session, egress)
        if country:
            res["country"] = country
    return res


async def probe_http(session, ip, port, cfg):
    """Anonymous HTTP proxy: CONNECT to the egress host, TLS handshake, then a
    GET through the tunnel — plain-GET-only proxies can't carry HTTPS (what
    modern sites and apps need), so they don't count."""
    try:
        reader, writer = await _tcp_connect(ip, port, cfg.connect_timeout)
    except (OSError, asyncio.TimeoutError):
        return None
    egress = ""
    try:
        hostport = (EGRESS_HOST + ":" + str(EGRESS_PORT)).encode()
        writer.write(b"CONNECT " + hostport + b" HTTP/1.1\r\nHost: " + hostport
                     + b"\r\n\r\n")
        await writer.drain()
        head = await _read_until_blank(reader, cfg.probe_timeout)
        parts = head.split(b" ", 2)
        if len(parts) < 2 or parts[1] != b"200":
            return None
        await _upgrade_tls(reader, writer, cfg.probe_timeout)
        writer.write(b"GET / HTTP/1.1\r\nHost: " + EGRESS_HOST.encode()
                     + b"\r\nConnection: close\r\n\r\n")
        await writer.drain()
        resp_head, body = await _read_response(reader, cfg.probe_timeout)
        status = resp_head.split(b" ", 2)
        if len(status) < 2 or status[1] != b"200":
            return None
        egress = body.decode("utf-8", "replace").strip()
    except (OSError, asyncio.TimeoutError, ssl.SSLError, ConnectionError,
            RuntimeError):
        return None
    finally:
        # wait_closed can stall after a failed TLS upgrade (the peer never
        # speaks TLS, so the close never completes) — cap it so a dead
        # endpoint can't hold a worker
        try:
            writer.close()
            await asyncio.wait_for(writer.wait_closed(), 2.0)
        except Exception:
            pass
    if not _is_ip(egress):
        return None
    res = {"egress": egress}
    if cfg.geo_lookup:
        # out-of-band lookup from the scanner itself, not through the proxy
        country = await _lookup_country(session, egress)
        if country:
            res["country"] = country
    return res


async def _llm_first_model(session, api, headers, ssl_param, cfg):
    try:
        async with session.get(api + "/models", headers=headers, ssl=ssl_param,
                               timeout=aiohttp.ClientTimeout(total=cfg.probe_timeout)) as r:
            if r.status != 200:
                return None
            raw = await r.content.read(262144)  # cap untrusted gateway bodies
            data = json.loads(raw)
    except Exception:
        return None
    models = data.get("data") if isinstance(data, dict) else data
    if isinstance(models, list):
        for m in models:
            if isinstance(m, dict) and m.get("id"):
                return str(m["id"])
            if isinstance(m, str) and m.strip():
                return m.strip()
    return None


async def _llm_chat(session, api, model, headers, ssl_param, cfg):
    """POST one probe message. Returns (result_dict_or_None, status_code)."""
    payload = {
        "model": model,
        "messages": [{"role": "user", "content": PROBE_MESSAGE}],
        "max_tokens": cfg.llm_max_tokens,
        "stream": False,
    }
    try:
        async with session.post(api + "/chat/completions", json=payload,
                                headers=headers, ssl=ssl_param,
                                timeout=aiohttp.ClientTimeout(total=cfg.chat_timeout)) as r:
            if r.status not in (200, 429):
                return None, r.status
            raw = (await r.content.read(262144)).decode("utf-8", "replace")
    except Exception:
        return None, None
    try:
        data = json.loads(raw)
    except (ValueError, TypeError):
        data = {}
    if r.status == 429:
        # rate-limited = the gateway really dispatched our request upstream
        return ({"model": model,
                 "reply": "(429 rate limited — dispatched upstream)",
                 "status": "429"}, 429)
    choices = data.get("choices") if isinstance(data, dict) else None
    if not isinstance(choices, list) or not choices:
        return None, r.status
    first = choices[0]
    raw_content = None
    text = None
    finish = ""
    if isinstance(first, dict):
        message = first.get("message")
        if isinstance(message, dict):
            raw_content = message.get("content")
        text = first.get("text")
        finish = str(first.get("finish_reason") or "")
    # some OpenAI-compatible servers return content as a list of parts or a
    # non-string; coerce without letting .strip() raise
    if isinstance(raw_content, list):
        content = "".join(p.get("text", "") if isinstance(p, dict) else str(p)
                          for p in raw_content)
    elif isinstance(raw_content, str):
        content = raw_content
    elif isinstance(text, str):
        content = text
    else:
        content = ""
    content = content.strip()
    if content:
        # ghost filter: a reply that ignores the probe and serves a fixed
        # greeting ("Hello! How can I help you today?") means there is no real
        # model behind it — weeks of catches showed those are the majority
        if cfg.llm_require_echo and not _echoes_probe(content):
            count("llm_ghost")
            log.debug("ghost gateway reply ignored: %r", content[:80])
            return None, r.status
        count("llm_hit")
        return {"model": model, "reply": content[:200], "status": "ok"}, r.status
    if finish.lower() == "length":
        # no visible answer but the budget ran out: reasoning models spent it
        count("llm_hit")
        return ({"model": model,
                 "reply": "(empty — token budget consumed in reasoning)",
                 "status": "length"}, r.status)
    count("llm_empty")
    return None, r.status


def _llm_auth_variants(cfg):
    """Two weak-auth flavors: the configured test key, plus a bare "Bearer"
    with an empty token — some gateways accept any random or empty key."""
    variants = []
    if cfg.llm_test_api_key:
        variants.append("Bearer " + cfg.llm_test_api_key)
    if "Bearer" not in variants:
        variants.append("Bearer")
    return variants


async def _llm_try(session, api, scheme, headers, ssl_param, cfg):
    """models -> chat against one concrete API base (already path-included)."""
    model = await _llm_first_model(session, api, headers, ssl_param, cfg)
    if not model:
        return None
    res, _status = await _llm_chat(session, api, model, headers, ssl_param, cfg)
    if res:
        res["scheme"] = scheme
        res["api_base"] = api  # the base that actually worked, e.g. http://ip:port/v1
        res["auth"] = headers.get("Authorization", "")  # which variant worked
    return res


async def _llm_combo(session, ip, port, scheme, auth, cfg):
    base = f"{scheme}://{ip}:{port}"
    ssl_param = False if scheme == "https" else None
    headers = {"Authorization": auth}
    # almost all gateways mount the API under /v1, a few serve it at the root;
    # try both, and /v1 wins when both respond
    results = await asyncio.gather(
        _llm_try(session, base + "/v1", scheme, headers, ssl_param, cfg),
        _llm_try(session, base, scheme, headers, ssl_param, cfg),
        return_exceptions=True)
    for res in results:
        if isinstance(res, dict):
            return res
    return None


async def probe_llm(session, ip, port, cfg):
    """OpenAI-compatible gateway: /models, then a probe message with a weak
    key.

    The API base is probed as {base}/v1 (the common layout) and {base} (the
    rare root layout), plus scheme http/https, plus the test key and a bare
    "Bearer" with an empty token; the first hit wins and the working base is
    recorded on the result.

    The whole matrix passes through an admission gate (LLM_CONCURRENCY), so
    at high concurrency checks wait cheaply here instead of piling requests
    into the shared HTTP pool past their own timeouts.
    """
    async with llm_gate(cfg):
        tasks = [_llm_combo(session, ip, port, scheme, auth, cfg)
                 for scheme in ("http", "https")
                 for auth in _llm_auth_variants(cfg)]
        results = await asyncio.gather(*tasks, return_exceptions=True)
    for res in results:
        if isinstance(res, dict):
            return res
    return None
    for res in results:
        if isinstance(res, dict):
            return res
    return None

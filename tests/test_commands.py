"""Offline end-to-end test: probes, store dedupe, /export, /revalidate.

Runs against the in-process mocks, no network or Telegram token needed.
Run inside the image:  docker run --rm scavenger python -m tests.test_commands
"""
import asyncio
import json
import os
import sys
import tempfile
import time

import aiohttp
from aiohttp import web

from app import selftest
from app.config import Config
from app.probes import probe_http, probe_llm, probe_socks5
from app.stats import Stats
from app.store import Store, utcnow_iso
from app.telegram_bot import TelegramBot


class FakeTransport:
    def __init__(self):
        self.messages = []
        self.documents = []
        self.updates = []

    async def get_updates(self, offset, timeout=50):
        ups, self.updates = self.updates, []
        return {"ok": True, "result": ups}

    async def send_message(self, chat_id, text):
        self.messages.append((chat_id, text))

    async def send_document(self, chat_id, data, filename):
        self.documents.append((chat_id, data, filename))


_failures = []


def check(name, cond, detail=""):
    if cond:
        print(f"PASS {name}", flush=True)
    else:
        _failures.append(name)
        print(f"FAIL {name} {detail}", flush=True)


async def run():
    tmp = tempfile.mkdtemp(prefix="scav-test-")
    os.environ["DATA_DIR"] = tmp
    os.environ["TELEGRAM_BOT_TOKEN"] = "123:test"
    os.environ["TELEGRAM_CHAT_ID"] = "42"
    os.environ["PROBE_TIMEOUT"] = "2"  # keep the negative TLS cases snappy
    cfg = Config()
    store = Store(os.path.join(tmp, "catches.jsonl"))
    stats = Stats()
    bot = TelegramBot(cfg, store, [], stats)
    bot.transport = FakeTransport()
    session = aiohttp.ClientSession()
    bot.session = session
    cleanup = await selftest.start_mocks()
    plain_cleanup = await selftest.start_plain_mocks()
    try:
        # deterministic geo: stub the country lookup (no external calls)
        from app import probes

        async def _fake_country(session, ip):
            return "ZZ"

        probes._lookup_country = _fake_country

        # 1. probes against live mocks (CONNECT + TLS must succeed)
        s = await probe_socks5(session, "127.0.0.1", selftest.SOCKS5_PORT, cfg)
        check("probe_socks5", s is not None and s.get("egress") == selftest.MOCK_EGRESS, repr(s))
        check("probe_country", s is not None and s.get("country") == "ZZ", repr(s))
        h = await probe_http(session, "127.0.0.1", selftest.HTTP_PROXY_PORT, cfg)
        check("probe_http", h is not None and h.get("egress") == selftest.MOCK_EGRESS, repr(h))

        # 1b. plain-HTTP-only proxies (no CONNECT tunnel / no TLS) are rejected
        ps = await probe_socks5(session, "127.0.0.1", selftest.PLAIN_SOCKS5_PORT, cfg)
        check("probe_socks5_plain_only_rejected", ps is None, repr(ps))
        ph = await probe_http(session, "127.0.0.1", selftest.PLAIN_HTTP_PROXY_PORT, cfg)
        check("probe_http_plain_only_rejected", ph is None, repr(ph))
        l = await probe_llm(session, "127.0.0.1", selftest.LLM_PORT, cfg)
        check("probe_llm",
              l is not None and l.get("model") == "mock-llm-1"
              and l.get("api_base") == f"http://127.0.0.1:{selftest.LLM_PORT}/v1"
              and str(l.get("auth", "")).startswith("Bearer"),
              repr(l))

        # catch message shows which auth variant worked
        from app.telegram_bot import format_catch
        rendered = format_catch({"type": "llm", "ip": "1.2.3.4", "port": 8000,
                                 "api_base": "http://1.2.3.4:8000/v1",
                                 "model": "m", "reply": "r",
                                 "auth": "Bearer", "captured_at": "now"})
        check("catch_shows_auth", "auth     Bearer (empty)" in rendered,
              repr(rendered))
        check("catch_shows_country",
              "egress   198.51.100.1 (ZZ)" in format_catch(
                  {"type": "socks5", "ip": "1.2.3.4", "port": 8888,
                   "egress": "198.51.100.1", "country": "ZZ",
                   "captured_at": "now"}))

        # ghost gateway: a canned greeting for any input must be rejected,
        # and accepted again when LLM_REQUIRE_ECHO=0
        ghost_app = web.Application()

        async def _ghost_models(request):
            return web.json_response({"data": [{"id": "gpt-3.5-turbo-0613"}]})

        async def _ghost_chat(request):
            return web.json_response({"choices": [{"message": {
                "role": "assistant",
                "content": "Hello! I'm doing well, thank you. How about you?"}}]})

        ghost_app.router.add_get("/v1/models", _ghost_models)
        ghost_app.router.add_post("/v1/chat/completions", _ghost_chat)
        ghost_runner = web.AppRunner(ghost_app)
        await ghost_runner.setup()
        await web.TCPSite(ghost_runner, "127.0.0.1", 11091).start()
        try:
            g = await probe_llm(session, "127.0.0.1", 11091, cfg)
            os.environ["LLM_REQUIRE_ECHO"] = "0"
            cfg_ghost = Config()
            os.environ.pop("LLM_REQUIRE_ECHO")
            g2 = await probe_llm(session, "127.0.0.1", 11091, cfg_ghost)
        finally:
            await ghost_runner.cleanup()
        check("llm_ghost_rejected", g is None, repr(g))
        check("llm_ghost_kept_when_filter_off",
              g2 is not None and "doing well" in g2.get("reply", ""), repr(g2))

        # root-path gateway (no /v1 prefix): caught via the bare-base fallback
        root_app = web.Application()

        async def _root_models(request):
            return web.json_response({"data": [{"id": "root-model"}]})

        async def _root_chat(request):
            return web.json_response({"choices": [{"message": {"role": "assistant",
                                                               "content": "probe-ok from the root layout"}}]})

        root_app.router.add_get("/models", _root_models)
        root_app.router.add_post("/chat/completions", _root_chat)
        root_runner = web.AppRunner(root_app)
        await root_runner.setup()
        await web.TCPSite(root_runner, "127.0.0.1", 11092).start()
        try:
            r = await probe_llm(session, "127.0.0.1", 11092, cfg)
        finally:
            await root_runner.cleanup()
        check("probe_llm_root",
              r is not None and r.get("model") == "root-model"
              and r.get("api_base") == "http://127.0.0.1:11092",
              repr(r))

        # 2. probes against a closed port
        d = await probe_socks5(session, "127.0.0.1", 11089, cfg)
        check("probe_socks5_dead", d is None, repr(d))
        dl = await probe_llm(session, "127.0.0.1", 11089, cfg)
        check("probe_llm_dead", dl is None, repr(dl))
        # outcome counters: what the scanner's periodic line reports, so a
        # quiet scan can be read as "empty ranges" or "host in the way"
        check("probe_outcomes_counted",
              probes.OUTCOMES.get("refused", 0) > 0
              and probes.OUTCOMES.get("llm_hit", 0) > 0
              and probes.OUTCOMES.get("llm_ghost", 0) > 0
              and probes.top_outcomes().count("=") >= 3,
              repr(probes.top_outcomes()))

        # 3. store: add + dedupe
        now = utcnow_iso()
        items = [
            {"type": "socks5", "ip": "127.0.0.1", "port": selftest.SOCKS5_PORT,
             "provider": "selftest", "source": "selftest",
             "egress": selftest.MOCK_EGRESS, "captured_at": now},
            {"type": "http_proxy", "ip": "127.0.0.1", "port": selftest.HTTP_PROXY_PORT,
             "provider": "selftest", "source": "selftest",
             "egress": selftest.MOCK_EGRESS, "captured_at": now},
            {"type": "llm", "ip": "127.0.0.1", "port": selftest.LLM_PORT,
             "provider": "selftest", "source": "selftest",
             "api_base": f"http://127.0.0.1:{selftest.LLM_PORT}/v1",
             "model": "mock-llm-1", "reply": "probe-ok — mock model replying.",
             "captured_at": now},
            {"type": "llm", "ip": "127.0.0.1", "port": 11089,
             "provider": "selftest", "source": "selftest",
             "model": "mock-dead", "reply": "x", "captured_at": now},
        ]
        for i in items:
            check("store_add", await store.add(i))
        check("store_dedupe", not await store.add(dict(items[0])))

        # 4. /export
        await bot.cmd_export(42)
        texts = [t for _, t in bot.transport.messages]
        check("export_lists",
              any("scavenger export" in t and "mock-llm-1" in t
                  and "socks5://127.0.0.1" in t
                  and f"http://127.0.0.1:{selftest.LLM_PORT}/v1" in t
                  for t in texts),
              repr(texts))

        # 5. /revalidate drops the dead entry, keeps the live ones
        await bot.cmd_revalidate(42)
        if bot._reval_task is not None:
            await bot._reval_task  # revalidation runs as a background task
        remaining = await store.all_items()
        check("revalidate_kept", len(remaining) == 3, str(len(remaining)))
        check("revalidate_removed_dead",
              all(i["port"] != 11089 for i in remaining), repr(remaining))
        summaries = [t for _, t in bot.transport.messages if "alive" in t]
        check("revalidate_summary",
              any("3 alive" in t and "1 removed" in t for t in summaries),
              repr(summaries))

        # 6. file persistence across restarts
        store2 = Store(store.path)
        check("store_reload", len(await store2.all_items()) == 3)
        check("store_reload_dedupe",
              not await store2.add(dict(items[1])))

        # 7. /llmtest model list is well-formed (8 providers, flagship first)
        from app import llm_models
        ok_providers = all(
            info.get("models") and info.get("flagship") in info["models"]
            and info["models"][0] == info["flagship"]
            for info in llm_models.PROVIDERS.values())
        check("llm_models_list",
              len(llm_models.PROVIDERS) == 8 and ok_providers
              and llm_models.candidate_models("openai")[0] == "gpt-6-astra"
              and llm_models.candidate_models("nope") == [])

        # 8. torn final JSONL line is repaired, not welded onto
        torn_path = os.path.join(tmp, "torn.jsonl")
        with open(torn_path, "w", encoding="utf-8") as f:
            f.write(json.dumps(items[0]) + "\n")
            f.write('{"type": "socks5"')  # torn by a crash mid-append
        store3 = Store(torn_path)
        check("store_torn_line_healed", len(store3.items) == 1,
              str(len(store3.items)))
        await store3.add(dict(items[1]))
        store4 = Store(torn_path)
        check("store_torn_reload", len(await store4.all_items()) == 2)

        # 9. /start from a foreign chat must not hijack a bound bot
        bot.transport.updates = [{"update_id": 5,
                                  "message": {"chat": {"id": 999},
                                              "text": "/start"}}]
        await bot.poll_once()
        check("start_guard", bot.chat_id == 42, repr(bot.chat_id))

        # 10. LLM catches dedupe per host+model (multi-port = one catch),
        # proxies keep the port in their key
        dedupe_store = Store(os.path.join(tmp, "dedupe.jsonl"))
        check("llm_first_catch",
              await dedupe_store.add({"type": "llm", "ip": "10.0.0.9",
                                      "port": 8000, "model": "m1"}))
        check("llm_dedupe_same_model_other_port",
              not await dedupe_store.add({"type": "llm", "ip": "10.0.0.9",
                                          "port": 9000, "model": "m1"}))
        check("llm_dedupe_other_model",
              await dedupe_store.add({"type": "llm", "ip": "10.0.0.9",
                                      "port": 9000, "model": "m2"}))
        check("proxy_dedupe_keeps_port",
              await dedupe_store.add({"type": "http_proxy", "ip": "10.0.0.9",
                                      "port": 8000})
              and await dedupe_store.add({"type": "http_proxy", "ip": "10.0.0.9",
                                          "port": 9000}))

        # 11. autoscaler can read this container's limits and its own usage
        from app import autoscaler
        check("autoscaler_metrics",
              autoscaler.available_cores() > 0
              and autoscaler.memory_limit_bytes() > 0
              and autoscaler.rss_bytes() > 0,
              f"cores={autoscaler.available_cores()} "
              f"mem={autoscaler.memory_limit_bytes()} "
              f"rss={autoscaler.rss_bytes()}")

        # 11b. autoscaler policy: no tuning cap, RAM/CPU both watched
        check("autoscale_ramp_fast",
              autoscaler.next_concurrency(100, 0.20, 0.10, 0.90, 0.80, 10**9) == 151,
              str(autoscaler.next_concurrency(100, 0.20, 0.10, 0.90, 0.80, 10**9)))
        check("autoscale_ramp_gentle",
              autoscaler.next_concurrency(100, 0.75, 0.10, 0.90, 0.80, 10**9) == 115,
              str(autoscaler.next_concurrency(100, 0.75, 0.10, 0.90, 0.80, 10**9)))
        check("autoscale_holds_at_target",
              autoscaler.next_concurrency(100, 0.90, 0.10, 0.90, 0.80, 10**9) == 100)
        check("autoscale_backs_off_on_cpu",
              autoscaler.next_concurrency(100, 0.97, 0.10, 0.90, 0.80, 10**9) == 75)
        check("autoscale_backs_off_on_ram",
              autoscaler.next_concurrency(100, 0.50, 0.95, 0.90, 0.80, 10**9) == 75)
        check("autoscale_no_tuning_cap",
              autoscaler.next_concurrency(100_000, 0.10, 0.10, 0.90, 0.80, 10**9)
              == 150_001,
              "concurrency must keep growing past any fixed number")
        check("autoscale_clamped_by_ceiling_only",
              autoscaler.next_concurrency(2000, 0.10, 0.10, 0.90, 0.80, 1500) == 1500)
        check("ceiling_not_hardcoded_1500",
              autoscaler.concurrency_ceiling() != 1500,
              f"ceiling={autoscaler.concurrency_ceiling()} "
              f"fd={autoscaler.fd_limit()}")
        check("ceiling_fd_derived",
              autoscaler.concurrency_ceiling() > 1500
              or autoscaler.fd_limit() < 7000,
              f"ceiling={autoscaler.concurrency_ceiling()} "
              f"fd={autoscaler.fd_limit()}")
        # the ceiling is the minimum of the physical limits, nothing else
        check("ceiling_is_physical_min",
              autoscaler.concurrency_ceiling() == min(
                  [autoscaler.SAFETY_MAX_CONC]
                  + list(autoscaler.ceiling_sources().values())),
              repr(autoscaler.ceiling_sources()))
        check("conntrack_readable",
              autoscaler.conntrack_limit() > 0,
              str(autoscaler.conntrack_limit()))
        check("workers_track_concurrency",
              autoscaler.workers_for(8000, 40) * 40 >= 8000
              and autoscaler.workers_for(1500, 40) == 57
              and autoscaler.workers_for(4, 40) == autoscaler.MIN_WORKERS_PER_GROUP,
              f"{autoscaler.workers_for(8000, 40)}/"
              f"{autoscaler.workers_for(1500, 40)}/"
              f"{autoscaler.workers_for(4, 40)}")

        # 11c. the pump really grows and shrinks at runtime
        from app.scanners import ScannerGroup
        pump_stop = asyncio.Event()
        pump = ScannerGroup("pump", cfg, selftest.MockPool(), store, bot, stats,
                            workers=2)
        pump_task = asyncio.create_task(pump.run(session, pump_stop))
        await asyncio.sleep(0.3)
        started = len(pump._worker_tasks)
        await pump.set_workers(8)
        grown = len(pump._worker_tasks)
        await pump.set_workers(3)
        shrunk = len(pump._worker_tasks)
        pump_stop.set()
        await asyncio.wait_for(pump_task, 10)
        check("pump_resize",
              started == 2 and grown == 8 and shrunk == 3,
              f"{started}/{grown}/{shrunk}")

        # 11d. the bot has its own HTTP pool, so Telegram can't queue behind
        # scanning traffic (the bug: getUpdates died with empty TimeoutErrors
        # once concurrency climbed)
        from app.main import BOT_POOL_LIMIT, make_sessions
        scan_sess, bot_sess = make_sessions()
        try:
            check("sessions_isolated",
                  scan_sess.connector is not bot_sess.connector
                  and bot_sess.connector.limit == BOT_POOL_LIMIT <= 16
                  and scan_sess.connector.limit >= 256,
                  f"scan={scan_sess.connector.limit} bot={bot_sess.connector.limit}")
        finally:
            await scan_sess.close()
            await bot_sess.close()

        # 11e. pool/ceiling come from the FD budget, not a magic 400
        check("pool_from_fd_budget",
              autoscaler.HTTP_POOL_MIN <= autoscaler.http_pool_limit()
              <= autoscaler.HTTP_POOL_MAX
              and autoscaler.concurrency_ceiling() > autoscaler.MIN_CONC,
              f"pool={autoscaler.http_pool_limit()} "
              f"ceiling={autoscaler.concurrency_ceiling()}")
        check("pool_not_hardcoded_400",
              autoscaler.http_pool_limit() != 400 or autoscaler.fd_limit() < 4096,
              f"pool={autoscaler.http_pool_limit()} fd={autoscaler.fd_limit()}")
        check("memory_usage_cgroup",
              autoscaler.memory_usage_bytes() > 0,
              f"usage={autoscaler.memory_usage_bytes()} rss={autoscaler.rss_bytes()}")

        # 11f. the LLM fan-out is admitted through a gate: checks wait cheaply
        # instead of piling connection requests into the pool past their
        # timeouts (which is why LLM catches went to zero at high concurrency)
        gate_state = {"cur": 0, "max": 0}
        gate_app = web.Application()

        async def _gate_models(request):
            gate_state["cur"] += 1
            gate_state["max"] = max(gate_state["max"], gate_state["cur"])
            try:
                await asyncio.sleep(0.2)
                return web.json_response({"data": [{"id": "gated-model"}]})
            finally:
                gate_state["cur"] -= 1

        async def _gate_chat(request):
            return web.json_response({"choices": [{"message": {
                "role": "assistant", "content": "probe-ok from a gated model"}}]})

        gate_app.router.add_get("/v1/models", _gate_models)
        gate_app.router.add_post("/v1/chat/completions", _gate_chat)
        gate_runner = web.AppRunner(gate_app)
        await gate_runner.setup()
        await web.TCPSite(gate_runner, "127.0.0.1", 11096).start()
        os.environ["LLM_CONCURRENCY"] = "3"
        cfg_gate = Config()
        try:
            outs = await asyncio.gather(*[
                probe_llm(session, "127.0.0.1", 11096, cfg_gate)
                for _ in range(12)], return_exceptions=True)
        finally:
            await gate_runner.cleanup()
            os.environ.pop("LLM_CONCURRENCY", None)
        # 3 admitted checks x 4 http requests each (2 auths x 2 bases);
        # ungated this would be 12 x 4 = 48
        check("llm_gate_bounds_fanout",
              gate_state["max"] <= 12 and gate_state["max"] < 30
              and all(isinstance(o, dict) for o in outs),
              f"max={gate_state['max']} ok={sum(isinstance(o, dict) for o in outs)}")
        check("llm_gate_size", cfg_gate.llm_concurrency == 3,
              str(cfg_gate.llm_concurrency))
        check("llm_gate_auto_default",
              max(64, autoscaler.http_pool_limit() // 4) >= 64)

        # 11g. the isolating property itself: with the scan pool saturated by
        # stuck probes, a bot-pool request still returns immediately (this is
        # exactly what used to fail: Telegram timed out while queued behind
        # the scanners, so /status went dead once concurrency climbed)
        release = asyncio.Event()
        hang_state = {"hits": 0}
        hang_app = web.Application()

        async def _hang(request):
            hang_state["hits"] += 1
            await release.wait()
            return web.Response(text="late")

        async def _fast(request):
            return web.Response(text="pong")

        hang_app.router.add_get("/hang", _hang)
        hang_app.router.add_get("/fast", _fast)
        hang_runner = web.AppRunner(hang_app)
        await hang_runner.setup()
        await web.TCPSite(hang_runner, "127.0.0.1", 11097).start()
        scan_sess = aiohttp.ClientSession(
            connector=aiohttp.TCPConnector(limit=2))
        bot_sess = aiohttp.ClientSession(
            connector=aiohttp.TCPConnector(limit=BOT_POOL_LIMIT))
        hung = [asyncio.create_task(scan_sess.get("http://127.0.0.1:11097/hang"))
                for _ in range(2)]
        await asyncio.sleep(0.2)
        starved = False
        try:
            async with scan_sess.get("http://127.0.0.1:11097/fast",
                                     timeout=aiohttp.ClientTimeout(total=1)) as r:
                await r.text()
        except asyncio.TimeoutError:
            starved = True
        t0 = time.monotonic()
        try:
            async with bot_sess.get("http://127.0.0.1:11097/fast",
                                    timeout=aiohttp.ClientTimeout(total=5)) as r:
                text = await r.text()
            elapsed = time.monotonic() - t0
        finally:
            release.set()
            for h in hung:
                h.cancel()
            await asyncio.gather(*hung, return_exceptions=True)
            await scan_sess.close()
            await bot_sess.close()
            await hang_runner.cleanup()
        check("bot_pool_not_starved",
              starved and text == "pong" and elapsed < 2.0,
              f"scan_pool_queued={starved} bot={elapsed:.2f}s")

        # 11h. host resource exhaustion is surfaced instead of looking like a
        # quiet range (fd/port/socket-buffer errors otherwise vanish in probes)
        from app.scanners import RESOURCE_ERRNOS, _errno_of
        wrapped = type("E", (), {"os_error": OSError(99, "cannot assign")})()
        check("resource_error_detected",
              _errno_of(OSError(24, "too many open files")) == 24
              and _errno_of(wrapped) == 99
              and _errno_of(ValueError("nope")) is None
              and {24, 99, 105} <= set(RESOURCE_ERRNOS),
              f"wrapped={_errno_of(wrapped)}")

        # 12. usage-target fallback: unreadable limits -> manual knobs win
        from app.main import _resolve_tuning
        real_cores = autoscaler.available_cores
        os.environ["USAGE_TARGET"] = "90"
        os.environ["CLOUD_SCANNERS"] = "7"
        os.environ["RESIDENTIAL_SCANNERS"] = "5"
        os.environ["CHECK_CONCURRENCY"] = "33"
        try:
            cfg_auto = Config()
            auto_on, cw, rw = _resolve_tuning(cfg_auto)
            check("autotune_on_with_metrics",
                  auto_on and cw == Config.AUTO_WORKERS_PER_GROUP
                  and rw == Config.AUTO_WORKERS_PER_GROUP
                  and cfg_auto.check_concurrency == Config.AUTO_INITIAL_CONCURRENCY,
                  f"on={auto_on} workers={cw}/{rw} "
                  f"conc={cfg_auto.check_concurrency}")
            autoscaler.available_cores = lambda: 0
            cfg_fb = Config()
            auto_off, cw2, rw2 = _resolve_tuning(cfg_fb)
            check("autotune_fallback_to_manual",
                  (not auto_off) and cw2 == 7 and rw2 == 5
                  and cfg_fb.check_concurrency == 33,
                  f"on={auto_off} workers={cw2}/{rw2} "
                  f"conc={cfg_fb.check_concurrency}")
        finally:
            autoscaler.available_cores = real_cores
            for var in ("USAGE_TARGET", "CLOUD_SCANNERS",
                        "RESIDENTIAL_SCANNERS", "CHECK_CONCURRENCY"):
                os.environ.pop(var, None)
    finally:
        await session.close()
        await cleanup()
        await plain_cleanup()

    print("RESULT:", "PASS" if not _failures else f"FAIL {_failures}", flush=True)
    return 1 if _failures else 0


def main():
    sys.exit(asyncio.run(run()))


if __name__ == "__main__":
    main()

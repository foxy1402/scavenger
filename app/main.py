import asyncio
import logging
import os
import signal
import sys
import time

import aiohttp
from aiohttp import web

from app import autoscaler
from app.config import Config
from app.ranges import CloudRangePool, ResidentialPool
from app.scanners import ScannerGroup
from app.stats import Stats
from app.store import Store
from app.telegram_bot import RealTransport, TelegramBot
from app.web import make_app

log = logging.getLogger("scavenger")

_selftest_ok = False

# the bot's own pool: it never shares a connector with the scanners, so a
# scanner pool busy with tens of thousands of probes can never delay a
# /status reply or a catch message (they used to queue behind the probes and
# time out once concurrency climbed)
BOT_POOL_LIMIT = 8


def make_sessions():
    """(scanner session, bot session) — two pools on purpose.

    The scanner session is sized from the container's FD budget; the bot
    session is tiny and private, so Telegram latency is independent of how
    many probes are in flight.
    """
    scan = aiohttp.ClientSession(
        connector=aiohttp.TCPConnector(limit=autoscaler.http_pool_limit(),
                                       ttl_dns_cache=600))
    bot = aiohttp.ClientSession(
        connector=aiohttp.TCPConnector(limit=BOT_POOL_LIMIT,
                                       ttl_dns_cache=600))
    return scan, bot


async def _selftest_watchdog(stats, stop, timeout_s):
    global _selftest_ok
    deadline = time.monotonic() + timeout_s
    while not stop.is_set():
        total = sum(stats.catches.values())
        if total >= 3:
            _selftest_ok = True
            log.info("SELFTEST OK 3/3")
            stop.set()
            return
        if time.monotonic() > deadline:
            log.info("SELFTEST FAIL %d/3", total)
            stop.set()
            return
        await asyncio.sleep(0.2)


def _watch(task):
    """Log crashes loudly: an unattended container must not lose a scanner
    or the bot silently while /healthz keeps answering 200."""
    def _cb(t):
        if not t.cancelled() and t.exception() is not None:
            log.error("task %s crashed: %r", t.get_name(), t.exception())
    task.add_done_callback(_cb)
    return task


def _resolve_tuning(cfg):
    """Decide the tuning mode: (autoscale_enabled, cloud_workers, res_workers).

    Usage-target mode needs readable container limits; without them the
    autoscaler can't hold a percentage, so fall back to the manual knobs
    instead of running on the built-in autoscaler defaults. In autoscale
    mode cfg.check_concurrency is set to the ramp-up starting point.
    """
    if not cfg.usage_target:
        return False, cfg.cloud_scanners, cfg.residential_scanners
    if autoscaler.available_cores() <= 0 or \
            autoscaler.memory_limit_bytes() <= 0:
        log.warning("USAGE_TARGET=%d%% set but this container's CPU/RAM "
                    "limits are unreadable — falling back to the manual knobs "
                    "(CLOUD_SCANNERS=%d RESIDENTIAL_SCANNERS=%d "
                    "CHECK_CONCURRENCY=%d)", cfg.usage_target,
                    cfg.cloud_scanners, cfg.residential_scanners,
                    cfg.check_concurrency)
        return False, cfg.cloud_scanners, cfg.residential_scanners
    cfg.check_concurrency = cfg.AUTO_INITIAL_CONCURRENCY
    log.info("usage-target mode: USAGE_TARGET=%d%% RAM_TARGET=%d%% — "
             "auto-tuning concurrency (CLOUD_SCANNERS / RESIDENTIAL_SCANNERS "
             "/ CHECK_CONCURRENCY are ignored)", cfg.usage_target,
             cfg.ram_target)
    return True, cfg.AUTO_WORKERS_PER_GROUP, cfg.AUTO_WORKERS_PER_GROUP


async def amain():
    global _selftest_ok
    logging.basicConfig(level=logging.INFO,
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    cfg = Config()
    soft, hard = autoscaler.raise_fd_limit()
    if hard > soft:
        log.info("raised nofile limit %d → %d", soft, hard)
    autoscale, cloud_workers, res_workers = _resolve_tuning(cfg)
    os.makedirs(cfg.data_dir, exist_ok=True)
    store = Store(os.path.join(cfg.data_dir, "catches.jsonl"))
    if store.items:
        log.info("loaded %d existing catches from %s", len(store.items), store.path)
    stats = Stats()
    for item in store.items:
        # seed so /status reports pre-existing catches after a restart
        stats.record(item.get("type", "?"))
    log.info("scavenger starting | ports=%s providers=%s cloud_workers=%d "
             "res_workers=%d concurrency=%d data_dir=%s selftest=%s telegram=%s",
             ",".join(map(str, cfg.scan_ports)), ",".join(cfg.providers),
             cloud_workers, res_workers, cfg.check_concurrency,
             cfg.data_dir, cfg.selftest,
             "on" if cfg.telegram_token else "off")

    session, bot_session = make_sessions()
    if not cfg.llm_concurrency:  # keep the LLM fan-out inside the HTTP pool
        cfg.llm_concurrency = max(64, autoscaler.http_pool_limit() // 4)
    log.info("http pools: scanners limit=%d, bot limit=%d, llm probe gate=%d",
             autoscaler.http_pool_limit(), BOT_POOL_LIMIT, cfg.llm_concurrency)
    bot = TelegramBot(cfg, store, [], stats)
    bot.session = session          # revalidation probes use the scan pool
    if cfg.telegram_token:
        # the bot gets its own pool: Telegram must never queue behind probes
        bot.transport = RealTransport(bot_session, cfg.telegram_token)
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            loop.add_signal_handler(sig, stop.set)
        except NotImplementedError:
            pass

    web_runner = web.AppRunner(make_app(cfg))
    await web_runner.setup()
    await web.TCPSite(web_runner, "0.0.0.0", cfg.port).start()
    log.info("web up on 0.0.0.0:%d", cfg.port)

    cleanup = None
    tasks = []
    if cfg.selftest:
        from app import selftest
        cfg.scan_ports = selftest.mock_ports()
        cfg.sample_per_24 = 1
        cfg.geo_lookup = False  # no external geo calls in the self-test
        cleanup = await selftest.start_mocks()
        log.info("selftest mocks up on 127.0.0.1:%d:%d:%d",
                 selftest.SOCKS5_PORT, selftest.HTTP_PROXY_PORT, selftest.LLM_PORT)
        group = ScannerGroup("selftest", cfg, selftest.MockPool(),
                             store, bot, stats, workers=1)
        bot.groups = [group]
        tasks.append(_watch(asyncio.create_task(group.run(session, stop))))
        tasks.append(_watch(asyncio.create_task(_selftest_watchdog(stats, stop, 90))))
    else:
        cloud_pool = CloudRangePool(cfg.providers)
        log.info("fetching cloud IP feeds…")
        for attempt in range(5):
            try:
                sizes = await cloud_pool.refresh(session)
                stats.feed_sizes = sizes
                if any(sizes.values()):
                    break
            except Exception as e:
                log.warning("initial feed refresh failed (attempt %d): %s",
                            attempt + 1, e)
            await asyncio.sleep(5)
        groups = [
            ScannerGroup("cloud", cfg, cloud_pool, store, bot, stats,
                         cloud_workers),
            ScannerGroup("residential", cfg, ResidentialPool(), store, bot, stats,
                         res_workers),
        ]
        bot.groups = groups
        if autoscale:
            tasks.append(_watch(asyncio.create_task(
                autoscaler.Autoscaler(cfg, groups, stats).run(stop))))
        for g in groups:
            tasks.append(_watch(asyncio.create_task(g.run(session, stop))))

    bot_task = _watch(asyncio.create_task(bot.start(stop)))

    await stop.wait()
    log.info("shutting down…")
    bot_task.cancel()
    try:
        # bounded so a stalled task can't eat the PaaS grace period and
        # SIGKILL us before the Telegram backup below gets its window
        await asyncio.wait_for(
            asyncio.gather(*tasks, bot_task, return_exceptions=True), timeout=10)
    except asyncio.TimeoutError:
        log.warning("shutdown gather timed out; proceeding to backup")
    try:
        await bot.flush_pending()
        await bot.send_backup()
    except Exception as e:
        log.warning("shutdown telegram backup failed: %s", e)
    await web_runner.cleanup()
    await session.close()
    await bot_session.close()
    if cleanup is not None:
        await cleanup()
    log.info("bye")
    if cfg.selftest and not _selftest_ok:
        sys.exit(1)


def main():
    try:
        asyncio.run(amain())
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()

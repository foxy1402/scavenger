import asyncio
import ipaddress
import logging
import random
import time

from app import probes
from app.probes import probe_http, probe_llm, probe_socks5
from app.ranges import CloudRangePool
from app.store import utcnow_iso

log = logging.getLogger("scavenger.scanners")

PROBE_TYPES = (("socks5", probe_socks5), ("http_proxy", probe_http), ("llm", probe_llm))

# Host-level resource exhaustion is otherwise invisible: probes swallow their
# exceptions and report "nothing here", so running out of file descriptors,
# ephemeral ports or socket buffers looks exactly like a quiet range. Name it
# when it happens — it is the difference between "tune lower" and "no luck".
RESOURCE_ERRNOS = {12: "ENOMEM", 23: "ENFILE", 24: "EMFILE",
                   99: "EADDRNOTAVAIL", 105: "ENOBUFS"}


def _errno_of(res):
    errno = getattr(res, "errno", None)
    if errno is None:  # aiohttp wraps OS errors in ClientConnectorError
        errno = getattr(getattr(res, "os_error", None), "errno", None)
    return errno if errno in RESOURCE_ERRNOS else None


class ScannerGroup:
    """A pool of worker loops pulling /24 units from a pool and probing them."""

    def __init__(self, name, cfg, pool, store, bot, stats, workers):
        self.name = name
        self.cfg = cfg
        self.pool = pool
        self.store = store
        self.bot = bot
        self.stats = stats
        self.workers = workers
        self.concurrency = max(1, cfg.check_concurrency)
        self.sem = asyncio.Semaphore(self.concurrency)
        self.units_done = 0
        self.checks_done = 0
        self.catches = 0
        self._worker_tasks = None  # set by run(); None = not started yet
        self._session = None
        self._stop = None
        self._resource_warned_at = 0.0

    def set_concurrency(self, n):
        """Resize the probe semaphore at runtime (autoscaler hook). Tasks
        already holding the old semaphore release back into it; new
        acquisitions use the replacement."""
        n = max(1, int(n))
        if n == self.concurrency:
            return
        self.concurrency = n
        self.sem = asyncio.Semaphore(n)

    async def set_workers(self, n):
        """Grow/shrink the worker pump at runtime (autoscaler hook).

        Workers only exist to keep the semaphore saturated: each one parks a
        whole unit of checks on it and waits. If the pump is smaller than
        concurrency / checks-per-unit, the pump becomes the real cap and the
        autoscaler can never reach its CPU target — so the two are sized
        together. Shrinking cancels and reaps the surplus workers here;
        growth just adds tasks.
        """
        n = max(1, int(n))
        self.workers = n
        tasks = self._worker_tasks
        if tasks is None:  # not started yet: run() spawns this many
            return
        while len(tasks) > n:
            t = tasks.pop()
            t.cancel()
            try:
                await t
            except asyncio.CancelledError:
                pass
            except Exception as e:
                log.warning("%s worker exited with %r", self.name, e)
        while len(tasks) < n:
            tasks.append(asyncio.create_task(
                self._worker(self._session, self._stop),
                name=f"{self.name}-worker-{len(tasks)}"))

    async def run(self, session, stop):
        self._session, self._stop = session, stop
        self._worker_tasks = []
        await self.set_workers(self.workers)
        refresher = (asyncio.create_task(self._refresher(session, stop))
                     if isinstance(self.pool, CloudRangePool) else None)
        try:
            await stop.wait()
        finally:
            # the pump may have grown since run() started: take the live list
            live = list(self._worker_tasks)
            if refresher:
                live.append(refresher)
            for t in live:
                t.cancel()
            await asyncio.gather(*live, return_exceptions=True)

    async def _refresher(self, session, stop):
        while True:
            interval = self.cfg.feed_refresh_hours * 3600
            if not self.pool.ready or not any(self.pool.lists.values()):
                interval = min(interval, 300)
            try:
                await asyncio.wait_for(stop.wait(), timeout=interval)
                return
            except asyncio.TimeoutError:
                pass
            try:
                sizes = await self.pool.refresh(session)
                self.stats.feed_sizes = sizes
            except Exception as e:
                log.warning("%s feed refresh failed: %s", self.name, e)

    async def _worker(self, session, stop):
        while not stop.is_set():
            try:
                provider, cidr24 = await self.pool.next_unit()
            except Exception as e:
                # a pool hiccup must not kill the worker silently
                log.warning("%s pool error: %s", self.name, e)
                await asyncio.sleep(1)
                continue
            if cidr24 is None:
                await asyncio.sleep(5)
                continue
            try:
                await self._scan_unit(session, provider, cidr24)
            except Exception as e:
                log.debug("%s unit %s failed: %s", self.name, cidr24, e)
            self.units_done += 1
            if self.units_done % 100 == 0:
                log.info("%s: units=%d checks=%d catches=%d conc=%d outcomes=%s",
                         self.name, self.units_done, self.checks_done,
                         self.catches, self.concurrency, probes.top_outcomes())

    async def _scan_unit(self, session, provider, cidr24):
        net = ipaddress.ip_network(cidr24)
        count = net.num_addresses
        k = min(self.cfg.sample_per_24, count)
        # k >= count means the block is fully covered: probe ALL of it
        # (a /31 feed entry or SAMPLE_PER_24 >= 256 must not degrade to 1 IP)
        offsets = (random.sample(range(count), k) if k < count
                   else list(range(count)))
        tasks = []
        for off in offsets:
            ip = str(net.network_address + off)
            for port in self.cfg.scan_ports:
                tasks.append(self._check(session, ip, port, provider))
        await asyncio.gather(*tasks, return_exceptions=True)

    async def _check(self, session, ip, port, provider):
        async with self.sem:
            self.checks_done += 1
            try:
                results = await asyncio.gather(
                    *(fn(session, ip, port, self.cfg) for _, fn in PROBE_TYPES),
                    return_exceptions=True)
            except Exception:
                return
        # record outside the semaphore: the Telegram send must not hold a
        # probe slot
        for (ptype, _), res in zip(PROBE_TYPES, results):
            if isinstance(res, BaseException):
                self._note_resource_error(res)
            elif isinstance(res, dict):
                await self._record(ptype, ip, port, provider, res)

    def _note_resource_error(self, res):
        errno = _errno_of(res)
        if errno is None:
            return
        now = time.monotonic()
        if now - self._resource_warned_at < 60:
            return
        self._resource_warned_at = now
        log.warning("%s: probes are failing with %s — this container is out "
                    "of network resources, so results here are not real "
                    "scans; lower USAGE_TARGET/RAM_TARGET or raise the "
                    "container's limits", self.name, RESOURCE_ERRNOS[errno])

    async def _record(self, ptype, ip, port, provider, res):
        item = {
            "type": ptype,
            "ip": ip,
            "port": port,
            "provider": provider or "-",
            "source": self.name,
            "captured_at": utcnow_iso(),
        }
        item.update(res)
        if await self.store.add(item):
            self.catches += 1
            self.stats.record(ptype)
            log.info("CATCH %s %s:%d (%s/%s)",
                     ptype, ip, port, self.name, provider or "-")
            await self.bot.send_catch(item)

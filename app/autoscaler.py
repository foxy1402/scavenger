"""Percentage-driven autoscaler.

Instead of hand-tuning CLOUD_SCANNERS / RESIDENTIAL_SCANNERS /
CHECK_CONCURRENCY per instance and redeploying until the numbers fit, set
`USAGE_TARGET=90` (and optionally `RAM_TARGET`) and this loop raises or
lowers each scanner group's concurrency until the process sits near that
share of its container's CPU quota and memory limit.

Measurements come from the cgroup the container actually runs in, so the
target is a share of the *container's* limits (Docker --cpus / PaaS plan),
not of the host's cores:

  cpu  — /sys/fs/cgroup/cpu.max (v2) or cpu.cfs_quota_us (v1) for the
         quota, /proc/self/stat utime+stime deltas for usage
  ram  — /sys/fs/cgroup/memory.max (v2) or memory.limit_in_bytes (v1) for
         the limit, /proc/self/statm RSS for usage

Control loop: one sample every INTERVAL_S; ramp up quickly (x1.5) while far
below target, gently (x1.15) inside the hysteresis band, and back off
(x0.75) above it — memory readings lag reality, so backing off quickly
matters more than probing the exact ceiling.

There is deliberately **no tuning cap** on concurrency: the loop keeps
raising it until the CPU target is met, so it finds the instance's own
optimum instead of an arbitrary number. Two real limits remain, and both
are physical rather than chosen:

  ram  — the RAM target is a hard guard; on a small instance it binds
         first (concurrency stops growing, CPU may stay under target, and
         that is correct: an OOM kill is a SIGKILL and would skip the
         shutdown Telegram backup)
  fds  — the process file-descriptor limit (each in-flight check holds up
         to two raw sockets, plus the shared aiohttp pool). When this binds
         the loop says so loudly, because it is the one limit that cannot
         be met by waiting.

Workers stay fixed and generous: each worker keeps ~40 checks queued, so
only the group concurrency semaphore is resized at runtime (acquire/release
pairs stay on the same object, which makes it a safe knob to swap).
"""
import asyncio
import logging
import os
import resource
import time

log = logging.getLogger("scavenger.autoscaler")

MIN_CONC = 4
MIN_WORKERS_PER_GROUP = 4
MAX_WORKERS_PER_GROUP = 2048
WORKER_SLACK = 1.5  # keep the pump comfortably ahead of the semaphore
# not a tuning knob: just a guard against absurd integers. The controller
# finds its own equilibrium — the RAM target is the practical ceiling on
# small instances, the FD limit on any instance (one check holds up to two
# raw sockets, plus the shared aiohttp pool).
SAFETY_MAX_CONC = 100_000
FD_RESERVE = 512      # bot session, web server, feeds, transient sockets
HTTP_POOL_MIN = 256
HTTP_POOL_MAX = 8192  # the scanners' shared aiohttp pool
WARMUP_S = 90      # let pool/feed startup settle before measuring
INTERVAL_S = 30
BAND = 0.08        # hysteresis: only ramp up while this far below target
DOWN_MARGIN = 0.05  # back off once this far above target
FAST_RAMP_AT = 0.25  # this far below target: grow fast instead of gently


def _read(path):
    try:
        with open(path, "r") as f:
            return f.read().strip()
    except OSError:
        return ""


def available_cores():
    """CPU cores this container may actually use (0.0 when unknown)."""
    parts = _read("/sys/fs/cgroup/cpu.max").split()  # "20000 100000" | "max ..."
    if len(parts) == 2 and parts[0] != "max":
        try:
            return max(0.05, int(parts[0]) / int(parts[1]))
        except (ValueError, ZeroDivisionError):
            pass
    quota = _read("/sys/fs/cgroup/cpu/cpu.cfs_quota_us")
    period = _read("/sys/fs/cgroup/cpu/cpu.cfs_period_us")
    if quota and period and quota != "-1":
        try:
            return max(0.05, int(quota) / int(period))
        except (ValueError, ZeroDivisionError):
            pass
    try:
        return float(max(1, len(os.sched_getaffinity(0))))
    except (AttributeError, OSError):
        return float(os.cpu_count() or 0)


def memory_limit_bytes():
    """Container memory limit in bytes (0 when unknown)."""
    raw = _read("/sys/fs/cgroup/memory.max")
    if raw and raw != "max":
        try:
            return int(raw)
        except ValueError:
            pass
    raw = _read("/sys/fs/cgroup/memory/memory.limit_in_bytes")
    if raw:
        try:
            n = int(raw)
            if 0 < n < (1 << 62):  # v1 reports a huge sentinel when unlimited
                return n
        except ValueError:
            pass
    for line in _read("/proc/meminfo").splitlines():
        if line.startswith("MemTotal:"):
            try:
                return int(line.split()[1]) * 1024
            except (ValueError, IndexError):
                return 0
    return 0


def rss_bytes():
    """Resident memory of this process (0 when /proc is unavailable)."""
    try:
        with open("/proc/self/statm", "r") as f:
            pages = int(f.read().split()[1])
        return pages * os.sysconf("SC_PAGE_SIZE")
    except (OSError, ValueError, IndexError, AttributeError):
        return 0


def cpu_seconds():
    """Process CPU time (user+system) in seconds."""
    try:
        with open("/proc/self/stat", "r") as f:
            data = f.read()
        # comm can contain spaces/parens: split after the last ')'
        fields = data.rsplit(")", 1)[1].split()
        ticks = int(fields[11]) + int(fields[12])  # utime, stime
        return ticks / os.sysconf("SC_CLK_TCK")
    except (OSError, ValueError, IndexError, AttributeError):
        return 0.0


def _stat_value(text, key):
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0] == key:
            try:
                return int(parts[1])
            except ValueError:
                return 0
    return 0


def memory_usage_bytes():
    """Memory this container is charged for (falls back to RSS).

    This is the number the kernel's OOM killer compares against memory.max,
    and unlike /proc RSS it includes kernel-side socket buffers — which is
    where a scanner with tens of thousands of in-flight sockets actually
    spends memory. Reclaimable page cache ("file" / total_cache) is
    subtracted, since the kernel drops that before killing us.
    """
    used = _read("/sys/fs/cgroup/memory.current")
    if used:
        try:
            n = int(used)
        except ValueError:
            n = 0
        if n:
            stat = _read("/sys/fs/cgroup/memory.stat")
            cache = _stat_value(stat, "file")
            if cache and cache < n:
                n -= cache
            return n
    used = _read("/sys/fs/cgroup/memory/memory.usage_in_bytes")
    if used:
        try:
            n = int(used)
        except ValueError:
            n = 0
        if n:
            stat = _read("/sys/fs/cgroup/memory/memory.stat")
            cache = _stat_value(stat, "total_cache")
            if cache and cache < n:
                n -= cache
            return n
    return rss_bytes()


def fd_limit():
    """Soft limit on open file descriptors (0 when unlimited/unknown)."""
    try:
        soft = int(resource.getrlimit(resource.RLIMIT_NOFILE)[0])
    except (ValueError, OSError, AttributeError):
        return 0
    return soft if soft > 0 else 0


def raise_fd_limit():
    """Lift the soft nofile limit to the hard one, if it is lower.

    Runtimes routinely leave a low soft limit in place while the hard limit
    is generous; the concurrency ceiling is derived from this number, so
    lifting it is free headroom. Returns (before, after).
    """
    try:
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    except (ValueError, OSError, AttributeError):
        return 0, 0
    if hard < 0 or soft >= hard:  # -1 = RLIM_INFINITY
        return soft, soft
    try:
        resource.setrlimit(resource.RLIMIT_NOFILE, (hard, hard))
    except (ValueError, OSError):
        return soft, soft
    return soft, hard


def http_pool_limit():
    """Connection pool for the scanners' shared aiohttp session.

    A check fans out to up to four HTTP requests (2 schemes x 2 API bases),
    so a small pool does not throttle politely — it queues requests until
    their own timeouts expire, which wastes a slot's worth of memory and
    makes LLM probes useless at high concurrency. Sized from the FD budget
    instead: roughly an eighth of it, the rest going to the two raw sockets
    a check can hold.
    """
    limit = fd_limit()
    if limit <= 0:
        return HTTP_POOL_MAX
    return min(HTTP_POOL_MAX, max(HTTP_POOL_MIN, (limit - FD_RESERVE) // 8))


def conntrack_limit():
    """Host-side connection tracking table for this network namespace.

    Every probe connection is tracked, and when the table is full the kernel
    starts dropping packets — connections hang instead of being refused, so
    scanning silently degrades into timeouts (which is also how the OOM-free
    "ran for hours and caught nothing" case happens).
    """
    try:
        n = int(_read("/proc/sys/net/netfilter/nf_conntrack_max"))
    except ValueError:
        return 0
    return n if n > 0 else 0


def ceiling_sources():
    """The physical limits behind concurrency_ceiling(), for logging."""
    out = {}
    limit = fd_limit()
    if limit > 0:
        out["fds"] = max(MIN_CONC, (limit - FD_RESERVE - http_pool_limit()) // 4)
    ct = conntrack_limit()
    if ct > 0:
        # a check can hold two raw sockets across two groups, and the table
        # is shared with the bot, feeds and everything else in the namespace
        out["conntrack"] = max(MIN_CONC, int(ct * 0.8) // 4)
    return out


def concurrency_ceiling():
    """Highest concurrency worth attempting on this container.

    Not a tuning decision: these are the limits past which work stops being
    done at all — FDs run out (EMFILE) or the conntrack table overflows and
    packets get dropped, in both cases with probes failing while they still
    burn CPU and RAM. Everything else is left to the RAM target and the CPU
    loop, with no ceiling of its own. The bot has its own session and is
    never in this budget.
    """
    sources = ceiling_sources()
    if not sources:
        return SAFETY_MAX_CONC
    return min([SAFETY_MAX_CONC] + list(sources.values()))


def next_concurrency(conc, cpu_ratio, ram_ratio, cpu_target, ram_target, ceiling):
    """One control step. Pure function so the policy stays testable.

    Grow while either target still has headroom (RAM headroom is the only
    thing that stops growth when the CPU target is out of reach); shrink as
    soon as either metric overshoots; otherwise hold. The step is larger
    the further below target we are, so a fresh container converges in a
    few samples instead of half an hour.
    """
    head = min(cpu_target - cpu_ratio, ram_target - ram_ratio)
    if head > FAST_RAMP_AT:
        new = int(conc * 1.5) + 1
    elif head > BAND:
        new = int(conc * 1.15) + 1
    elif cpu_ratio > cpu_target + DOWN_MARGIN or \
            ram_ratio > ram_target + DOWN_MARGIN:
        new = int(conc * 0.75)
    else:
        new = conc
    return max(MIN_CONC, min(new, ceiling))


def workers_for(conc, checks_per_unit):
    """Worker pump size that can actually keep `conc` checks in flight.

    Each worker parks one whole unit (sampled IPs x ports) on the semaphore
    and waits for it, so `conc / checks_per_unit` workers suffice in theory
    — the slack absorbs the gap while a worker fetches its next unit.
    Without this coupling the semaphore target is unreachable: the pump,
    not the semaphore, becomes the cap.
    """
    per = max(1, checks_per_unit)
    want = int(conc / per * WORKER_SLACK) + 1
    return max(MIN_WORKERS_PER_GROUP, min(MAX_WORKERS_PER_GROUP, want))


class Autoscaler:
    """Resizes each group's concurrency to hold CPU/RAM near the targets."""

    def __init__(self, cfg, groups, stats):
        self.cfg = cfg
        self.groups = groups
        self.stats = stats
        self.cores = available_cores()
        self.mem_limit = memory_limit_bytes()
        self.ceiling = concurrency_ceiling()
        self.cpu_target = cfg.usage_target / 100.0
        self.ram_target = cfg.ram_target / 100.0
        self.conc = max(MIN_CONC, cfg.check_concurrency)
        self.per_unit = max(1, cfg.sample_per_24 * max(1, len(cfg.scan_ports)))
        self._ceiling_warned = False
        self._ram_warned = False

    async def _apply(self, conc):
        self.conc = conc
        workers = workers_for(conc, self.per_unit)
        for g in self.groups:
            g.set_concurrency(conc)
            await g.set_workers(workers)
        return workers

    async def run(self, stop):
        if self.cores <= 0 or self.mem_limit <= 0:
            log.warning("autoscale disabled: cannot read container CPU/RAM "
                        "limits (cores=%s mem=%s) — keeping concurrency=%d",
                        self.cores, self.mem_limit, self.conc)
            return
        log.info("autoscale: %.2f cores / %dMB limit — targets cpu %.0f%% ram %.0f%%"
                 " — concurrency ceiling %d (%s; http pool %d, no tuning cap)",
                 self.cores, self.mem_limit // (1 << 20),
                 self.cpu_target * 100, self.ram_target * 100,
                 self.ceiling,
                 ", ".join(f"{k} {v}" for k, v in ceiling_sources().items())
                 or "no limit readable",
                 http_pool_limit())
        try:
            await asyncio.wait_for(stop.wait(), timeout=WARMUP_S)
            return
        except asyncio.TimeoutError:
            pass
        last_cpu, last_t = cpu_seconds(), time.monotonic()
        while not stop.is_set():
            try:
                await asyncio.wait_for(stop.wait(), timeout=INTERVAL_S)
                return
            except asyncio.TimeoutError:
                pass
            now = time.monotonic()
            used = cpu_seconds()
            elapsed = max(0.001, now - last_t)
            cpu_ratio = (used - last_cpu) / (elapsed * self.cores)
            last_cpu, last_t = used, now
            ram = memory_usage_bytes()
            ram_ratio = ram / self.mem_limit
            old = self.conc
            new = next_concurrency(self.conc, cpu_ratio, ram_ratio,
                                   self.cpu_target, self.ram_target,
                                   self.ceiling)
            self.stats.usage = {
                "cpu": cpu_ratio, "cores": self.cores,
                "ram": ram, "rss": rss_bytes(), "mem_limit": self.mem_limit,
                "conc": new, "ceiling": self.ceiling,
                "pool": http_pool_limit(),
                "gate": getattr(self.cfg, "llm_concurrency", 0),
                "workers": workers_for(new, self.per_unit),
                "cpu_target": self.cpu_target * 100,
                "ram_target": self.ram_target * 100,
            }
            if new != self.conc:
                workers = await self._apply(new)
                log.info("autoscale: concurrency %d → %d, workers/group %d "
                         "(cpu %.0f%% ram %.0f%%%s)",
                         old, new, workers, cpu_ratio * 100, ram_ratio * 100,
                         " [ram-bound]" if ram_ratio > self.ram_target - BAND
                         and cpu_ratio < self.cpu_target - BAND else "")
            elif cpu_ratio < self.cpu_target - BAND \
                    and ram_ratio >= self.ram_target - BAND:
                # the small-instance case: memory is the binder, not cpu
                if not self._ram_warned:
                    self._ram_warned = True
                    log.info(
                        "autoscale: holding concurrency=%d — ram %.0f%% of the "
                        "%.0f%% target is the limit here, not cpu (%.0f%% of "
                        "%.0f%%); raise RAM_TARGET or the container's memory "
                        "limit to go further", self.conc, ram_ratio * 100,
                        self.ram_target * 100, cpu_ratio * 100,
                        self.cpu_target * 100)
            elif new == self.ceiling and cpu_ratio < self.cpu_target - BAND \
                    and not self._ceiling_warned:
                # the one limit waiting cannot fix: say it once, loudly
                self._ceiling_warned = True
                log.warning(
                    "autoscale: concurrency ceiling %d reached (%s) "
                    "but cpu is only %.0f%% of the %.0f%% target — raise the "
                    "container's nofile / conntrack limits to go higher",
                    self.ceiling,
                    ", ".join(f"{k} {v}" for k, v in ceiling_sources().items()),
                    cpu_ratio * 100, self.cpu_target * 100)

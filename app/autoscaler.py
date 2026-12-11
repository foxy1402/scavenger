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

Control loop: one sample every INTERVAL_S, slow ramp up (x1.15) inside a
hysteresis band, fast ramp down (x0.75) — memory readings lag reality, so
backing off quickly matters more than probing the exact ceiling. A hard
CPU-side effect of the design: worker counts are fixed (generous), only
the concurrency semaphore of each group is resized, which is a safe
runtime knob (acquire/release pairs stay on the same object).
"""
import asyncio
import logging
import os
import time

log = logging.getLogger("scavenger.autoscaler")

MIN_CONC = 4
MAX_CONC = 1500
WARMUP_S = 90      # let pool/feed startup settle before measuring
INTERVAL_S = 30
BAND = 0.08        # hysteresis: only ramp up while this far below target
DOWN_MARGIN = 0.05  # back off once this far above target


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


class Autoscaler:
    """Resizes each group's concurrency to hold CPU/RAM near the targets."""

    def __init__(self, cfg, groups, stats):
        self.cfg = cfg
        self.groups = groups
        self.stats = stats
        self.cores = available_cores()
        self.mem_limit = memory_limit_bytes()
        self.cpu_target = cfg.usage_target / 100.0
        self.ram_target = cfg.ram_target / 100.0
        self.conc = max(MIN_CONC, cfg.check_concurrency)

    def _apply(self, conc):
        self.conc = conc
        for g in self.groups:
            g.set_concurrency(conc)

    async def run(self, stop):
        if self.cores <= 0 or self.mem_limit <= 0:
            log.warning("autoscale disabled: cannot read container CPU/RAM "
                        "limits (cores=%s mem=%s) — keeping concurrency=%d",
                        self.cores, self.mem_limit, self.conc)
            return
        log.info("autoscale: %.2f cores / %dMB limit — targets cpu %.0f%% ram %.0f%%",
                 self.cores, self.mem_limit // (1 << 20),
                 self.cpu_target * 100, self.ram_target * 100)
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
            ram = rss_bytes()
            ram_ratio = ram / self.mem_limit
            if cpu_ratio < self.cpu_target - BAND and ram_ratio < self.ram_target - BAND:
                new = min(MAX_CONC, int(self.conc * 1.15) + 1)
            elif cpu_ratio > self.cpu_target + DOWN_MARGIN or \
                    ram_ratio > self.ram_target + DOWN_MARGIN:
                new = max(MIN_CONC, int(self.conc * 0.75))
            else:
                new = self.conc
            self.stats.usage = {
                "cpu": cpu_ratio, "cores": self.cores,
                "ram": ram, "mem_limit": self.mem_limit,
                "conc": new, "cpu_target": self.cpu_target * 100,
                "ram_target": self.ram_target * 100,
            }
            if new != self.conc:
                old = self.conc
                self._apply(new)
                log.info("autoscale: concurrency %d → %d (cpu %.0f%% ram %.0f%%%s)",
                         old, new, cpu_ratio * 100, ram_ratio * 100,
                         " [ram-bound]" if ram_ratio > self.ram_target - BAND
                         and cpu_ratio < self.cpu_target - BAND else "")

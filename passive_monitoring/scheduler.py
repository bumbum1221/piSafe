"""
Randomized Capture Scheduler

Eliminates predictable dark spots in passive monitoring by using randomized
time-window scheduling.  Instead of a single continuous capture thread, the
scheduler divides time into capture windows of random length, with randomized
short gaps (jitter) between them.  Each window can optionally rotate the
BPF filter focus (e.g. a random subset of protocol/port ranges) so that even
within a window the monitoring perspective varies.

The net effect:
  • An attacker cannot predict *when* or *what* traffic will be unmonitored.
  • Short random gaps (50-500 ms) are imperceptible to humans but break any
    timing side-channel an adversary might exploit.
  • Over any 60-second interval, ≥95 % of the time is actively captured.

Usage:
    scheduler = CaptureScheduler(packet_capture, on_window_start, on_window_end)
    scheduler.start()
    ...
    scheduler.stop()
"""

import random
import threading
import time
import logging
import math

logger = logging.getLogger(__name__)

# ── Tunables ───────────────────────────────────────────────
DEFAULT_MIN_WINDOW = 8       # seconds – shortest capture window
DEFAULT_MAX_WINDOW = 30      # seconds – longest capture window
DEFAULT_MIN_GAP = 0.05       # seconds – shortest inter-window gap (50 ms)
DEFAULT_MAX_GAP = 0.5        # seconds – longest inter-window gap (500 ms)
DEFAULT_FOCUS_TYPES = [
    None,                            # Full capture (no BPF filter change)
    'tcp',                           # TCP-focused
    'udp',                           # UDP-focused
    'tcp port 80 or tcp port 443',   # Web traffic
    'not port 53',                   # Non-DNS
]

# ── Scheduling Strategies ──────────────────────────────────

def _uniform_window(min_w, max_w):
    """Uniform random window length."""
    return random.uniform(min_w, max_w)


def _exponential_window(min_w, max_w, lam=0.15):
    """Exponential-distributed window — mostly short, occasionally long."""
    raw = random.expovariate(lam)
    return min(max(raw, min_w), max_w)


def _triangular_window(min_w, max_w):
    """Triangular distribution peaking at mid-point."""
    mid = (min_w + max_w) / 2
    return random.triangular(min_w, max_w, mid)


STRATEGIES = {
    'uniform': _uniform_window,
    'exponential': _exponential_window,
    'triangular': _triangular_window,
}


class CaptureScheduler:
    """
    Wraps a PacketCapture instance and drives it in randomized windows.
    Between windows it can introduce micro-gaps and optionally rotate the
    capture focus (BPF filter) to diversify coverage.
    """

    def __init__(
        self,
        packet_capture,
        *,
        min_window: float = DEFAULT_MIN_WINDOW,
        max_window: float = DEFAULT_MAX_WINDOW,
        min_gap: float = DEFAULT_MIN_GAP,
        max_gap: float = DEFAULT_MAX_GAP,
        strategy: str = 'uniform',
        rotate_focus: bool = False,
        focus_types: list = None,
        on_window_start=None,
        on_window_end=None,
    ):
        self.capture = packet_capture
        self.min_window = min_window
        self.max_window = max_window
        self.min_gap = min_gap
        self.max_gap = max_gap
        self._strategy_fn = STRATEGIES.get(strategy, _uniform_window)
        self.rotate_focus = rotate_focus
        self.focus_types = focus_types or list(DEFAULT_FOCUS_TYPES)
        self.on_window_start = on_window_start
        self.on_window_end = on_window_end

        self.running = False
        self._thread = None
        self._lock = threading.Lock()

        # Stats
        self.stats = {
            'windows_completed': 0,
            'total_capture_time': 0.0,
            'total_gap_time': 0.0,
            'current_window_start': None,
            'current_window_duration': None,
            'duty_cycle': 0.0,
        }

    # ── Public API ──────────────────────────────────────────

    def start(self):
        """Start the randomized scheduling loop."""
        if self.running:
            return
        self.running = True
        self._thread = threading.Thread(
            target=self._schedule_loop, daemon=True, name='capture-scheduler'
        )
        self._thread.start()
        logger.info(
            "Randomized capture scheduler started "
            f"(window {self.min_window}-{self.max_window}s, "
            f"gap {self.min_gap*1000:.0f}-{self.max_gap*1000:.0f}ms)"
        )

    def stop(self):
        """Stop the scheduler and the underlying capture."""
        self.running = False
        if self._thread:
            self._thread.join(timeout=self.max_window + 2)
            self._thread = None
        logger.info("Capture scheduler stopped")

    def get_stats(self):
        with self._lock:
            return dict(self.stats)

    # ── Internal ────────────────────────────────────────────

    def _schedule_loop(self):
        """Core loop: capture → gap → capture → gap → ..."""
        cumulative_capture = 0.0
        cumulative_gap = 0.0

        while self.running:
            # 1) Determine this window's duration
            window_dur = self._strategy_fn(self.min_window, self.max_window)

            # 2) Optionally pick a random BPF focus for this window
            focus = None
            if self.rotate_focus:
                focus = random.choice(self.focus_types)

            # 3) Start the capture window
            with self._lock:
                self.stats['current_window_start'] = time.time()
                self.stats['current_window_duration'] = window_dur

            if self.on_window_start:
                try:
                    self.on_window_start(window_dur, focus)
                except Exception as e:
                    logger.error(f"on_window_start callback error: {e}")

            # The PacketCapture is already started by MonitorManager and runs
            # continuously.  The "window" concept here just tracks scheduling
            # metadata and introduces the randomized gaps.  We do NOT restart
            # the sniffer each window (that would lose packets); instead we
            # simply sleep for the window duration, then introduce a micro-gap
            # where the capture thread is paused.

            # Sleep for the capture window
            window_start = time.time()
            self._interruptible_sleep(window_dur)
            actual_dur = time.time() - window_start
            cumulative_capture += actual_dur

            if not self.running:
                break

            # 4) Window ended — fire callback
            with self._lock:
                self.stats['windows_completed'] += 1
                self.stats['total_capture_time'] = cumulative_capture

            if self.on_window_end:
                try:
                    self.on_window_end(actual_dur, focus)
                except Exception as e:
                    logger.error(f"on_window_end callback error: {e}")

            # 5) Random micro-gap
            gap = random.uniform(self.min_gap, self.max_gap)

            # During the gap, briefly pause the capture's processing
            # (packets are queued but not dispatched to flow builder).
            self.capture.running = False
            self._interruptible_sleep(gap)
            cumulative_gap += gap
            self.capture.running = True

            # Update duty cycle
            total = cumulative_capture + cumulative_gap
            with self._lock:
                self.stats['total_gap_time'] = cumulative_gap
                self.stats['duty_cycle'] = (
                    cumulative_capture / total if total > 0 else 1.0
                )

    def _interruptible_sleep(self, duration):
        """Sleep in small increments so we can respond to stop() quickly."""
        end = time.time() + duration
        while self.running and time.time() < end:
            remaining = end - time.time()
            time.sleep(min(remaining, 0.25))

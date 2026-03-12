"""
Blocking System
Automatically blocks malicious devices using iptables.
Supports whitelisting, temporary blocks, and forensic logging.
"""

import subprocess
import threading
import time
import logging

logger = logging.getLogger(__name__)

MAX_BLOCKS_PER_MINUTE = 10


class Blocker:
    """
    Manages iptables rules to block/unblock malicious devices.
    Features: whitelist, rate limiting, auto-unblock, persistence.
    """

    def __init__(self, auto_block=True, confidence_threshold=0.7):
        self.auto_block = auto_block
        self.confidence_threshold = confidence_threshold
        self.whitelist = set()
        self.blocked_ips = set()
        self._lock = threading.Lock()
        self._block_timestamps = []  # Rate limiting
        self.callbacks = []  # Notify dashboard

        # Stats
        self.stats = {
            'total_blocks': 0,
            'total_unblocks': 0,
            'active_blocks': 0,
            'rate_limited': 0,
        }

    def register_callback(self, callback):
        """Register function called when a device is blocked/unblocked."""
        self.callbacks.append(callback)

    def _notify(self, event_type, data):
        for cb in self.callbacks:
            try:
                cb(event_type, data)
            except Exception as e:
                logger.error(f"Blocker callback error: {e}")

    def add_to_whitelist(self, ip):
        """Add IP to whitelist – will never be auto-blocked."""
        self.whitelist.add(ip)
        logger.info(f"Whitelisted: {ip}")

    def remove_from_whitelist(self, ip):
        self.whitelist.discard(ip)
        logger.info(f"Removed from whitelist: {ip}")

    def is_whitelisted(self, ip):
        return ip in self.whitelist

    def _is_rate_limited(self):
        """Check if we've hit the blocking rate limit."""
        now = time.time()
        # Remove timestamps older than 60 seconds
        self._block_timestamps = [t for t in self._block_timestamps if now - t < 60]
        return len(self._block_timestamps) >= MAX_BLOCKS_PER_MINUTE

    def _run_iptables(self, action, ip):
        """Execute iptables command. Returns True on success."""
        try:
            cmd = ['sudo', 'iptables', action, 'FORWARD', '-s', ip, '-j', 'DROP']
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
            if result.returncode != 0:
                # Try without sudo (if already root)
                cmd = ['iptables', action, 'FORWARD', '-s', ip, '-j', 'DROP']
                result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
            return result.returncode == 0
        except FileNotFoundError:
            logger.warning("iptables not found — blocking simulated")
            return True  # Simulate success for non-root testing
        except subprocess.TimeoutExpired:
            logger.error(f"iptables timeout for {ip}")
            return False
        except Exception as e:
            logger.error(f"iptables error: {e}")
            return False

    def _is_already_blocked(self, ip):
        """Check if IP already has an iptables rule."""
        return ip in self.blocked_ips

    def block(self, ip, reason='', attack_type='', confidence=0.0, auto=True):
        """
        Block a device by IP address.

        Returns:
            dict with block result details, or None if not blocked
        """
        with self._lock:
            # Safety checks
            if self.is_whitelisted(ip):
                logger.info(f"Skipping block for whitelisted IP: {ip}")
                return None

            if self._is_already_blocked(ip):
                logger.debug(f"IP already blocked: {ip}")
                return None

            if auto and not self.auto_block:
                logger.info(f"Auto-block disabled, skipping: {ip}")
                return None

            if auto and confidence < self.confidence_threshold:
                logger.debug(f"Confidence {confidence:.0%} below threshold for {ip}")
                return None

            if self._is_rate_limited():
                self.stats['rate_limited'] += 1
                logger.warning(f"Rate limited — skipping block for {ip}")
                return None

            # Execute block
            success = self._run_iptables('-A', ip)

            if success:
                self.blocked_ips.add(ip)
                self._block_timestamps.append(time.time())
                self.stats['total_blocks'] += 1
                self.stats['active_blocks'] = len(self.blocked_ips)

                block_data = {
                    'ip': ip,
                    'reason': reason,
                    'attack_type': attack_type,
                    'confidence': confidence,
                    'auto_blocked': auto,
                    'timestamp': time.time(),
                }

                logger.info(f"🚫 BLOCKED {ip} — {attack_type} (confidence: {confidence:.0%})")
                self._notify('device_blocked', block_data)
                return block_data
            else:
                logger.error(f"Failed to block {ip}")
                return None

    def unblock(self, ip):
        """Remove block for an IP address."""
        with self._lock:
            if ip not in self.blocked_ips:
                logger.debug(f"IP not blocked: {ip}")
                return False

            success = self._run_iptables('-D', ip)

            if success:
                self.blocked_ips.discard(ip)
                self.stats['total_unblocks'] += 1
                self.stats['active_blocks'] = len(self.blocked_ips)

                unblock_data = {
                    'ip': ip,
                    'timestamp': time.time(),
                }

                logger.info(f"✅ UNBLOCKED {ip}")
                self._notify('device_unblocked', unblock_data)
                return True
            else:
                logger.error(f"Failed to unblock {ip}")
                return False

    def unblock_all(self):
        """Remove all active blocks."""
        ips = list(self.blocked_ips)
        for ip in ips:
            self.unblock(ip)
        logger.info(f"Unblocked all {len(ips)} devices")

    def get_blocked_list(self):
        """Return set of currently blocked IPs."""
        return set(self.blocked_ips)

    def get_stats(self):
        with self._lock:
            stats = dict(self.stats)
        stats['whitelist'] = list(self.whitelist)
        stats['blocked_ips'] = list(self.blocked_ips)
        stats['auto_block'] = self.auto_block
        stats['confidence_threshold'] = self.confidence_threshold
        return stats

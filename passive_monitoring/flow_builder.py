"""
Flow Builder
Groups individual packets into bidirectional network flows (conversations)
and calculates per-flow statistics for ML feature extraction.
"""

import threading
import time
import logging
from collections import defaultdict

logger = logging.getLogger(__name__)

FLOW_TIMEOUT = 120        # seconds – idle flow considered complete
CLEANUP_INTERVAL = 30     # seconds – how often to check for expired flows

# TCP flag bitmasks
FIN = 0x01
SYN = 0x02
RST = 0x04
PSH = 0x08
ACK = 0x10
URG = 0x20
ECE = 0x40
CWR = 0x80


class Flow:
    """Represents a single bidirectional network flow."""

    __slots__ = [
        'flow_key', 'src_ip', 'dst_ip', 'src_port', 'dst_port', 'protocol',
        'start_time', 'end_time', 'last_packet_time',
        'fwd_packets', 'bwd_packets',
        'fwd_bytes', 'bwd_bytes',
        'fwd_pkt_lengths', 'bwd_pkt_lengths',
        'fwd_iats', 'bwd_iats',
        'fwd_last_time', 'bwd_last_time',
        'tcp_flags_fwd', 'tcp_flags_bwd',
        'fwd_psh_count', 'bwd_psh_count',
        'fwd_urg_count', 'bwd_urg_count',
        'fin_count', 'syn_count', 'rst_count', 'ack_count',
        'active_times', 'idle_times',
        '_last_active_time', '_is_idle',
    ]

    def __init__(self, flow_key, src_ip, dst_ip, src_port, dst_port, protocol, timestamp):
        self.flow_key = flow_key
        self.src_ip = src_ip
        self.dst_ip = dst_ip
        self.src_port = src_port
        self.dst_port = dst_port
        self.protocol = protocol
        self.start_time = timestamp
        self.end_time = timestamp
        self.last_packet_time = timestamp

        # Counters
        self.fwd_packets = 0
        self.bwd_packets = 0
        self.fwd_bytes = 0
        self.bwd_bytes = 0

        # Lists for statistical calculations
        self.fwd_pkt_lengths = []
        self.bwd_pkt_lengths = []
        self.fwd_iats = []
        self.bwd_iats = []

        # Last packet times per direction
        self.fwd_last_time = None
        self.bwd_last_time = None

        # TCP flags
        self.tcp_flags_fwd = 0
        self.tcp_flags_bwd = 0
        self.fwd_psh_count = 0
        self.bwd_psh_count = 0
        self.fwd_urg_count = 0
        self.bwd_urg_count = 0
        self.fin_count = 0
        self.syn_count = 0
        self.rst_count = 0
        self.ack_count = 0

        # Active/idle tracking
        self.active_times = []
        self.idle_times = []
        self._last_active_time = timestamp
        self._is_idle = False

    def add_packet(self, packet_info, is_forward):
        """Add a packet to this flow."""
        ts = packet_info['timestamp']
        length = packet_info['length']
        flags = packet_info.get('tcp_flags', 0)

        self.end_time = ts
        self.last_packet_time = ts

        # Active/idle tracking (threshold 1 second)
        gap = ts - self._last_active_time
        if gap > 1.0:
            self.idle_times.append(gap)
            self._is_idle = True
        else:
            self.active_times.append(gap)
            self._is_idle = False
        self._last_active_time = ts

        # Direction-specific updates
        if is_forward:
            self.fwd_packets += 1
            self.fwd_bytes += length
            self.fwd_pkt_lengths.append(length)
            if self.fwd_last_time is not None:
                self.fwd_iats.append(ts - self.fwd_last_time)
            self.fwd_last_time = ts
            self.tcp_flags_fwd |= flags
            if flags & PSH:
                self.fwd_psh_count += 1
            if flags & URG:
                self.fwd_urg_count += 1
        else:
            self.bwd_packets += 1
            self.bwd_bytes += length
            self.bwd_pkt_lengths.append(length)
            if self.bwd_last_time is not None:
                self.bwd_iats.append(ts - self.bwd_last_time)
            self.bwd_last_time = ts
            self.tcp_flags_bwd |= flags
            if flags & PSH:
                self.bwd_psh_count += 1
            if flags & URG:
                self.bwd_urg_count += 1

        # Global flag counts
        if flags & FIN:
            self.fin_count += 1
        if flags & SYN:
            self.syn_count += 1
        if flags & RST:
            self.rst_count += 1
        if flags & ACK:
            self.ack_count += 1

    @property
    def duration(self):
        return max(self.end_time - self.start_time, 0.000001)

    @property
    def total_packets(self):
        return self.fwd_packets + self.bwd_packets

    @property
    def total_bytes(self):
        return self.fwd_bytes + self.bwd_bytes

    def is_expired(self, now):
        return (now - self.last_packet_time) > FLOW_TIMEOUT

    def is_tcp_closed(self):
        return self.fin_count >= 2 or self.rst_count > 0

    def to_dict(self):
        """Export flow data as dictionary for feature extraction."""
        return {
            'flow_key': self.flow_key,
            'src_ip': self.src_ip,
            'dst_ip': self.dst_ip,
            'src_port': self.src_port,
            'dst_port': self.dst_port,
            'protocol': self.protocol,
            'start_time': self.start_time,
            'end_time': self.end_time,
            'duration': self.duration,
            'fwd_packets': self.fwd_packets,
            'bwd_packets': self.bwd_packets,
            'total_packets': self.total_packets,
            'fwd_bytes': self.fwd_bytes,
            'bwd_bytes': self.bwd_bytes,
            'total_bytes': self.total_bytes,
            'fwd_pkt_lengths': list(self.fwd_pkt_lengths),
            'bwd_pkt_lengths': list(self.bwd_pkt_lengths),
            'fwd_iats': list(self.fwd_iats),
            'bwd_iats': list(self.bwd_iats),
            'tcp_flags_fwd': self.tcp_flags_fwd,
            'tcp_flags_bwd': self.tcp_flags_bwd,
            'fin_count': self.fin_count,
            'syn_count': self.syn_count,
            'rst_count': self.rst_count,
            'ack_count': self.ack_count,
            'fwd_psh_count': self.fwd_psh_count,
            'bwd_psh_count': self.bwd_psh_count,
            'fwd_urg_count': self.fwd_urg_count,
            'bwd_urg_count': self.bwd_urg_count,
            'active_times': list(self.active_times),
            'idle_times': list(self.idle_times),
        }


class FlowBuilder:
    """
    Groups packets into bidirectional flows and triggers callbacks
    when flows are completed (timeout, TCP close, or manual export).
    """

    def __init__(self, flow_timeout=FLOW_TIMEOUT, cleanup_interval=CLEANUP_INTERVAL):
        self.flow_timeout = flow_timeout
        self.cleanup_interval = cleanup_interval
        self.active_flows = {}
        self.callbacks = []
        self._lock = threading.Lock()
        self._cleanup_thread = None
        self.running = False

        # Stats
        self.stats = {
            'total_flows_created': 0,
            'total_flows_completed': 0,
            'active_flow_count': 0,
        }

    def register_callback(self, callback):
        """Register function called with completed flow dict."""
        self.callbacks.append(callback)

    def _make_flow_key(self, src_ip, dst_ip, src_port, dst_port, protocol):
        return f"{src_ip}:{src_port}->{dst_ip}:{dst_port}:{protocol}"

    def process_packet(self, packet_info):
        """Process a single packet – add to existing flow or create new one."""
        src_ip = packet_info['src_ip']
        dst_ip = packet_info['dst_ip']
        src_port = packet_info['src_port']
        dst_port = packet_info['dst_port']
        protocol = packet_info['protocol']

        fwd_key = self._make_flow_key(src_ip, dst_ip, src_port, dst_port, protocol)
        bwd_key = self._make_flow_key(dst_ip, src_ip, dst_port, src_port, protocol)

        completed_flow = None

        with self._lock:
            if fwd_key in self.active_flows:
                self.active_flows[fwd_key].add_packet(packet_info, is_forward=True)
                flow = self.active_flows[fwd_key]
            elif bwd_key in self.active_flows:
                self.active_flows[bwd_key].add_packet(packet_info, is_forward=False)
                flow = self.active_flows[bwd_key]
            else:
                # Create new flow
                flow = Flow(
                    flow_key=fwd_key,
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    src_port=src_port,
                    dst_port=dst_port,
                    protocol=protocol,
                    timestamp=packet_info['timestamp'],
                )
                flow.add_packet(packet_info, is_forward=True)
                self.active_flows[fwd_key] = flow
                self.stats['total_flows_created'] += 1

            self.stats['active_flow_count'] = len(self.active_flows)

            # Check if flow should be closed (TCP FIN/RST)
            if protocol == 6 and flow.is_tcp_closed():
                completed_flow = self._extract_completed_flow(flow)

        # Run callbacks OUTSIDE the lock to avoid blocking packet processing
        if completed_flow is not None:
            self._dispatch_callbacks(completed_flow)

    def _extract_completed_flow(self, flow):
        """Remove a completed flow from active_flows and return its data.
        Must be called with self._lock held."""
        key = flow.flow_key
        if key in self.active_flows:
            del self.active_flows[key]
        self.stats['total_flows_completed'] += 1
        self.stats['active_flow_count'] = len(self.active_flows)
        return flow.to_dict()

    def _dispatch_callbacks(self, flow_data):
        """Run callbacks for a completed flow. Called outside the lock."""
        for cb in self.callbacks:
            try:
                cb(flow_data)
            except Exception as e:
                logger.error(f"Flow callback error: {e}")

    def _cleanup_loop(self):
        """Periodically expire idle flows."""
        while self.running:
            time.sleep(self.cleanup_interval)
            now = time.time()
            completed = []
            with self._lock:
                for key, flow in list(self.active_flows.items()):
                    if flow.is_expired(now):
                        completed.append(self._extract_completed_flow(flow))

            # Run callbacks OUTSIDE the lock
            for flow_data in completed:
                self._dispatch_callbacks(flow_data)

            if completed:
                logger.debug(f"Expired {len(completed)} idle flows")

    def start(self):
        """Start the flow cleanup thread."""
        if self.running:
            return
        self.running = True
        self._cleanup_thread = threading.Thread(
            target=self._cleanup_loop, daemon=True, name="flow-cleanup"
        )
        self._cleanup_thread.start()
        logger.info("Flow builder started")

    def stop(self):
        """Stop and export all remaining active flows."""
        self.running = False
        if self._cleanup_thread:
            self._cleanup_thread.join(timeout=5)
        # Export remaining flows (callbacks run outside lock)
        completed = []
        with self._lock:
            for flow in list(self.active_flows.values()):
                completed.append(self._extract_completed_flow(flow))
        for flow_data in completed:
            self._dispatch_callbacks(flow_data)
        logger.info("Flow builder stopped")

    def get_stats(self):
        with self._lock:
            return dict(self.stats)

"""
Packet Capture Engine
Captures network packets in real-time using Scapy with queue-based processing.
"""

import threading
import time
import logging
from queue import Queue, Full
from collections import defaultdict
from scapy.all import sniff, IP, TCP, UDP, ICMP, DNS, Ether, ARP

logger = logging.getLogger(__name__)

QUEUE_SIZE = 10000


class PacketCapture:
    """
    High-performance packet capture engine with queue-based architecture.
    Thread 1 (capture) -> Queue -> Thread 2 (processor)
    """

    def __init__(self, interface, packet_queue_size=QUEUE_SIZE, bpf_filter=None):
        self.interface = interface
        self.packet_queue = Queue(maxsize=packet_queue_size)
        self.running = False
        self.callbacks = []
        self.bpf_filter = bpf_filter  # BPF filter to avoid capturing duplicates

        # Performance stats
        self.stats = {
            'total_packets': 0,
            'tcp_packets': 0,
            'udp_packets': 0,
            'icmp_packets': 0,
            'other_packets': 0,
            'dropped_packets': 0,
            'processing_errors': 0,
            'arp_packets': 0,
            'start_time': None,
            'packets_per_second': 0.0,
        }
        self._stats_lock = threading.Lock()
        self._capture_thread = None
        self._processor_thread = None
        self._stats_thread = None
        self._last_pps_check = 0
        self._last_pps_count = 0

    def register_callback(self, callback):
        """Register a function to be called with each processed packet."""
        self.callbacks.append(callback)

    def _packet_handler(self, packet):
        """Called by Scapy for each captured packet. Adds to queue quickly."""
        if not self.running:
            return
        try:
            self.packet_queue.put_nowait(packet)
        except Full:
            with self._stats_lock:
                self.stats['dropped_packets'] += 1

    def _extract_packet_info(self, packet):
        """Extract metadata dictionary from a raw Scapy packet."""
        info = {
            'timestamp': float(packet.time),
            'length': len(packet),
            'src_ip': None,
            'dst_ip': None,
            'protocol': 0,
            'src_port': 0,
            'dst_port': 0,
            'tcp_flags': 0,
            'tcp_flags_str': '',
            'payload_size': 0,
            'src_mac': None,
            'dst_mac': None,
            'is_dns': False,
            'dns_query': None,
        }

        # MAC layer
        if packet.haslayer(Ether):
            info['src_mac'] = packet[Ether].src
            info['dst_mac'] = packet[Ether].dst

        # IP layer
        if not packet.haslayer(IP):
            return None  # Skip non-IP packets for flow analysis
        
        ip_layer = packet[IP]
        info['src_ip'] = ip_layer.src
        info['dst_ip'] = ip_layer.dst
        info['protocol'] = ip_layer.proto

        # TCP
        if packet.haslayer(TCP):
            tcp = packet[TCP]
            info['src_port'] = tcp.sport
            info['dst_port'] = tcp.dport
            info['tcp_flags'] = int(tcp.flags)
            info['tcp_flags_str'] = str(tcp.flags)
            info['payload_size'] = len(tcp.payload) if tcp.payload else 0
            with self._stats_lock:
                self.stats['tcp_packets'] += 1

        # UDP
        elif packet.haslayer(UDP):
            udp = packet[UDP]
            info['src_port'] = udp.sport
            info['dst_port'] = udp.dport
            info['payload_size'] = len(udp.payload) if udp.payload else 0
            with self._stats_lock:
                self.stats['udp_packets'] += 1

            # DNS
            if packet.haslayer(DNS):
                info['is_dns'] = True
                try:
                    dns = packet[DNS]
                    if dns.qd:
                        info['dns_query'] = dns.qd.qname.decode('utf-8', errors='ignore')
                except Exception:
                    pass

        # ICMP
        elif packet.haslayer(ICMP):
            icmp = packet[ICMP]
            info['src_port'] = icmp.type
            info['dst_port'] = icmp.code
            with self._stats_lock:
                self.stats['icmp_packets'] += 1
        else:
            with self._stats_lock:
                self.stats['other_packets'] += 1

        with self._stats_lock:
            self.stats['total_packets'] += 1

        return info

    def _processor_loop(self):
        """Process packets from the queue and dispatch to callbacks."""
        logger.info("Packet processor thread started")
        while self.running or not self.packet_queue.empty():
            try:
                packet = self.packet_queue.get(timeout=1)
                packet_info = self._extract_packet_info(packet)
                if packet_info:
                    for cb in self.callbacks:
                        try:
                            cb(packet_info)
                        except Exception as e:
                            logger.error(f"Callback error: {e}")
                            with self._stats_lock:
                                self.stats['processing_errors'] += 1
            except Exception:
                # Queue.get timeout — just loop again
                pass
        logger.info("Packet processor thread stopped")

    def _capture_loop(self):
        """Run Scapy sniff in a thread."""
        logger.info(f"Packet capture started on {self.interface}")
        if self.bpf_filter:
            logger.info(f"BPF filter applied: {self.bpf_filter}")
        try:
            sniff(
                iface=self.interface,
                prn=self._packet_handler,
                store=False,
                filter=self.bpf_filter or '',
                stop_filter=lambda _: not self.running,
            )
        except Exception as e:
            logger.error(f"Capture error: {e}")
        logger.info("Packet capture thread stopped")

    def _stats_updater(self):
        """Update packets-per-second stat periodically."""
        while self.running:
            time.sleep(2)
            now = time.time()
            with self._stats_lock:
                elapsed = now - self._last_pps_check if self._last_pps_check else 2
                diff = self.stats['total_packets'] - self._last_pps_count
                self.stats['packets_per_second'] = round(diff / elapsed, 1) if elapsed > 0 else 0
                self._last_pps_check = now
                self._last_pps_count = self.stats['total_packets']

    def start(self):
        """Start packet capture and processing threads."""
        if self.running:
            logger.warning("Packet capture already running")
            return

        self.running = True
        self.stats['start_time'] = time.time()
        self._last_pps_check = time.time()
        self._last_pps_count = 0

        self._capture_thread = threading.Thread(
            target=self._capture_loop, daemon=True, name="pkt-capture"
        )
        self._processor_thread = threading.Thread(
            target=self._processor_loop, daemon=True, name="pkt-processor"
        )
        self._stats_thread = threading.Thread(
            target=self._stats_updater, daemon=True, name="pkt-stats"
        )

        self._capture_thread.start()
        self._processor_thread.start()
        self._stats_thread.start()
        logger.info("Packet capture engine started")

    def stop(self):
        """Stop all capture threads."""
        if not self.running:
            return
        logger.info("Stopping packet capture...")
        self.running = False
        if self._capture_thread:
            self._capture_thread.join(timeout=5)
        if self._processor_thread:
            self._processor_thread.join(timeout=5)
        if self._stats_thread:
            self._stats_thread.join(timeout=3)
        logger.info("Packet capture stopped")

    def get_stats(self):
        """Return a copy of current statistics."""
        with self._stats_lock:
            s = dict(self.stats)
            s['queue_usage'] = self.packet_queue.qsize()
            s['queue_capacity'] = self.packet_queue.maxsize
            s['queue_percent'] = round(
                (self.packet_queue.qsize() / self.packet_queue.maxsize) * 100, 1
            )
            return s

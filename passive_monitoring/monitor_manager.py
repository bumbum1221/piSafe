"""
Monitor Manager
Orchestrates all passive monitoring components and provides
a unified interface for start/stop, configuration, and WebSocket events.
"""

import threading
import time
import json
import logging
import os

from passive_monitoring.arp_spoofer import ARPSpoofer
from passive_monitoring.packet_capture import PacketCapture
from passive_monitoring.flow_builder import FlowBuilder
from passive_monitoring.feature_extractor import extract_features, features_to_vector
from passive_monitoring.ml_detector import MLDetector
from passive_monitoring.blocker import Blocker
from passive_monitoring.scheduler import CaptureScheduler

logger = logging.getLogger(__name__)

# Severity mapping
SEVERITY_MAP = {
    'DDoS': 'critical',
    'DoS': 'critical',
    'BotNet': 'critical',
    'Reconnaissance': 'high',
    'PortScan': 'high',
    'BruteForce': 'high',
    'Theft': 'critical',
    'Infiltration': 'high',
    'Anomaly': 'medium',
    'Unknown': 'medium',
    'Normal': 'low',
}


class MonitorManager:
    """
    Central orchestrator for the passive monitoring system.
    Connects: ARP Spoofer -> Packet Capture -> Flow Builder ->
              Feature Extraction -> ML Detection -> Blocking -> WebSocket
    """

    def __init__(self, socketio=None):
        self.socketio = socketio
        self.running = False

        # Components (initialized on start)
        self.arp_spoofer = None
        self.packet_capture = None
        self.flow_builder = None
        self.ml_detector = MLDetector()
        self.blocker = Blocker()
        self.scheduler = None

        # Configuration
        self.config = {
            'interface': None,
            'gateway_ip': None,
            'targets': [],
            'use_arp_spoof': False,
            'auto_block': True,
            'confidence_threshold': 0.7,
            'baseline_learning': False,
        }

        # Real-time data for dashboard
        self._recent_alerts = []
        self._recent_flows = []
        self._max_recent = 100
        self._lock = threading.Lock()
        self._heartbeat_thread = None
        self._flow_count_since_emit = 0

        # Register blocker callbacks
        self.blocker.register_callback(self._on_block_event)

    def configure(self, interface, gateway_ip, targets=None, use_arp_spoof=False,
                  auto_block=True, confidence_threshold=0.7):
        """Configure the monitor before starting."""
        self.config['interface'] = interface
        self.config['gateway_ip'] = gateway_ip
        self.config['targets'] = targets or []
        self.config['use_arp_spoof'] = use_arp_spoof
        self.config['auto_block'] = auto_block
        self.config['confidence_threshold'] = confidence_threshold

        self.blocker.auto_block = auto_block
        self.blocker.confidence_threshold = confidence_threshold

    def start(self):
        """Start all monitoring components."""
        if self.running:
            logger.warning("Monitor already running")
            return False

        interface = self.config['interface']
        if not interface:
            raise ValueError("Network interface not configured")

        # Validate ARP spoof requirements upfront
        if self.config['use_arp_spoof']:
            gateway = self.config.get('gateway_ip', '').strip()
            if not gateway or gateway == 'Unknown':
                raise ValueError(
                    "ARP Spoofing requires a valid Gateway IP. "
                    "Please enter the gateway/router IP address."
                )

        # ── Reset in-memory state for a fresh session ──
        with self._lock:
            self._recent_alerts.clear()
            self._recent_flows.clear()
            self._flow_count_since_emit = 0
        self.ml_detector.stats = {
            'total_predictions': 0,
            'attacks_detected': 0,
            'anomalies_detected': 0,
            'rule_based_detections': 0,
        }
        self.blocker.blocked_ips.clear()
        self.blocker.stats = {
            'total_blocks': 0,
            'total_unblocks': 0,
            'active_blocks': 0,
            'rate_limited': 0,
        }

        logger.info("=" * 60)
        logger.info("STARTING PASSIVE MONITORING SYSTEM")
        logger.info("=" * 60)

        try:
            # 1. ARP Spoofer (optional)
            if self.config['use_arp_spoof']:
                logger.info("Starting ARP Spoofer...")
                self.arp_spoofer = ARPSpoofer(
                    interface=interface,
                    gateway_ip=self.config['gateway_ip'],
                    targets=self.config['targets'],
                )
                self.arp_spoofer.start()
                time.sleep(1)

            # 2. Flow Builder
            logger.info("Starting Flow Builder...")
            self.flow_builder = FlowBuilder()
            self.flow_builder.register_callback(self._on_flow_complete)
            self.flow_builder.start()

            # 3. Packet Capture
            logger.info("Starting Packet Capture...")
            # When ARP spoofing, apply BPF filter to avoid capturing our own
            # forwarded packets (which would cause duplicates)
            bpf_filter = None
            if self.arp_spoofer and self.arp_spoofer.running:
                try:
                    from scapy.all import get_if_hwaddr
                    our_mac = get_if_hwaddr(interface)
                    if our_mac:
                        # Only capture packets NOT sourced from our MAC
                        # (forwarded packets have our MAC as src at layer 2)
                        bpf_filter = f"not ether src {our_mac}"
                        logger.info(f"ARP spoof active — BPF dedup filter: {bpf_filter}")
                except Exception as e:
                    logger.warning(f"Could not set BPF dedup filter: {e}")

            self.packet_capture = PacketCapture(
                interface=interface,
                bpf_filter=bpf_filter,
            )
            self.packet_capture.register_callback(self.flow_builder.process_packet)
            self.packet_capture.start()

            # 4. Baseline learning
            if self.config.get('baseline_learning'):
                self.ml_detector.start_baseline_learning()

            self.running = True

            # 5. Randomized capture scheduler (dark-spot mitigation)
            logger.info("Starting Randomized Capture Scheduler...")
            self.scheduler = CaptureScheduler(
                self.packet_capture,
                min_window=8,
                max_window=30,
                min_gap=0.05,
                max_gap=0.5,
                strategy='uniform',
                rotate_focus=False,
            )
            self.scheduler.start()

            # 6. Heartbeat thread for periodic WebSocket updates
            self._heartbeat_thread = threading.Thread(
                target=self._heartbeat_loop, daemon=True, name="monitor-heartbeat"
            )
            self._heartbeat_thread.start()

            # Store status in database
            self._save_status('running')
            self._emit('monitor_started', {'status': 'running'})

            logger.info("PASSIVE MONITORING SYSTEM STARTED SUCCESSFULLY")
            return True

        except Exception as e:
            logger.error(f"Failed to start monitoring: {e}")
            self.stop()
            raise

    def stop(self):
        """Stop all monitoring components gracefully.
        
        Always attempts cleanup of ALL components, even if start() failed
        midway. This prevents resource leaks like IP forwarding staying enabled.
        """
        was_running = self.running

        if was_running:
            logger.info("=" * 60)
            logger.info("STOPPING PASSIVE MONITORING SYSTEM")
            logger.info("=" * 60)

        self.running = False

        # Stop in reverse order — always try all, even on partial start
        if self.scheduler:
            try:
                self.scheduler.stop()
            except Exception as e:
                logger.error(f"Error stopping scheduler: {e}")
            self.scheduler = None

        if self.packet_capture:
            try:
                self.packet_capture.stop()
            except Exception as e:
                logger.error(f"Error stopping packet capture: {e}")
            self.packet_capture = None

        if self.flow_builder:
            try:
                self.flow_builder.stop()
            except Exception as e:
                logger.error(f"Error stopping flow builder: {e}")
            self.flow_builder = None

        if self.arp_spoofer:
            try:
                self.arp_spoofer.stop()
            except Exception as e:
                logger.error(f"Error stopping ARP spoofer: {e}")
            self.arp_spoofer = None

        if self._heartbeat_thread:
            self._heartbeat_thread.join(timeout=5)
            self._heartbeat_thread = None

        self._save_status('stopped')
        if was_running:
            self._emit('monitor_stopped', {'status': 'stopped'})
            logger.info("PASSIVE MONITORING SYSTEM STOPPED")

    def _on_flow_complete(self, flow_data):
        """Called when a flow completes. Runs feature extraction and ML detection."""
        try:
            # Feature extraction
            features, metadata = extract_features(flow_data)
            feature_vector = features_to_vector(features)

            # ML detection
            result = self.ml_detector.predict(features, feature_vector)

            # Baseline learning (pass features dict for UNSW mapping)
            if self.ml_detector.baseline_learning and not result['is_attack']:
                self.ml_detector.add_baseline_sample(features)

            # Build flow summary for storage/display
            flow_summary = {
                'src_ip': metadata['src_ip'],
                'dst_ip': metadata['dst_ip'],
                'src_port': flow_data['src_port'],
                'dst_port': flow_data['dst_port'],
                'protocol': flow_data['protocol'],
                'duration': round(flow_data['duration'], 3),
                'total_packets': flow_data['total_packets'],
                'total_bytes': flow_data['total_bytes'],
                'fwd_packets': flow_data['fwd_packets'],
                'bwd_packets': flow_data['bwd_packets'],
                'is_attack': result['is_attack'],
                'attack_type': result['attack_type'],
                'confidence': round(result['confidence'], 3),
                'is_anomaly': result.get('is_anomaly', False),
                'anomaly_score': round(result.get('anomaly_score', 0.0), 3),
                'detection_source': result['detection_source'],
                'timestamp': time.time(),
            }

            # Store in recent flows
            with self._lock:
                self._recent_flows.append(flow_summary)
                if len(self._recent_flows) > self._max_recent:
                    self._recent_flows = self._recent_flows[-self._max_recent:]
                self._flow_count_since_emit += 1

            # Save flow to database
            self._save_flow(flow_summary, features)

            # Handle attack detection
            if result['is_attack']:
                self._handle_attack(flow_summary, result)

            # Emit flow update (batched via heartbeat to avoid flooding)

        except Exception as e:
            logger.error(f"Error processing flow: {e}")

    def _handle_attack(self, flow_summary, result):
        """Handle a detected attack: create alert, optionally block."""
        severity = SEVERITY_MAP.get(result['attack_type'], 'medium')

        alert = {
            'device_ip': flow_summary['src_ip'],
            'alert_type': 'attack' if result['detection_source'] != 'baseline' else 'anomaly',
            'severity': severity,
            'attack_name': result['attack_type'],
            'confidence': result['confidence'],
            'details': {
                'src_ip': flow_summary['src_ip'],
                'dst_ip': flow_summary['dst_ip'],
                'src_port': flow_summary['src_port'],
                'dst_port': flow_summary['dst_port'],
                'protocol': flow_summary['protocol'],
                'total_packets': flow_summary['total_packets'],
                'total_bytes': flow_summary['total_bytes'],
                'duration': flow_summary['duration'],
                'reasons': result.get('reasons', []),
                'detection_source': result['detection_source'],
            },
            'timestamp': time.time(),
        }

        # Store alert
        with self._lock:
            self._recent_alerts.append(alert)
            if len(self._recent_alerts) > self._max_recent:
                self._recent_alerts = self._recent_alerts[-self._max_recent:]

        self._save_alert(alert)

        # Emit alert immediately
        self._emit('new_alert', alert)

        logger.warning(
            f"🚨 ATTACK DETECTED: {result['attack_type']} from {flow_summary['src_ip']} "
            f"(confidence: {result['confidence']:.0%})"
        )

        # Auto-block if enabled
        if self.blocker.auto_block and result['confidence'] >= self.blocker.confidence_threshold:
            block_result = self.blocker.block(
                ip=flow_summary['src_ip'],
                reason=f"ML Detection: {result['attack_type']}",
                attack_type=result['attack_type'],
                confidence=result['confidence'],
                auto=True,
            )
            if block_result:
                self._save_block(block_result, alert)

    def _on_block_event(self, event_type, data):
        """Callback from blocker for block/unblock events."""
        self._emit(event_type, data)

    def _heartbeat_loop(self):
        """Send periodic status updates via WebSocket."""
        while self.running:
            time.sleep(2)
            try:
                status = self.get_status()
                self._emit('status_update', status)

                # Batch emit recent flows
                with self._lock:
                    if self._flow_count_since_emit > 0:
                        recent = self._recent_flows[-10:]
                        self._flow_count_since_emit = 0
                        self._emit('flows_update', {'flows': recent})
            except Exception as e:
                logger.error(f"Heartbeat error: {e}")

    def _emit(self, event, data):
        """Emit a WebSocket event if SocketIO is available."""
        if self.socketio:
            try:
                self.socketio.emit(event, data, namespace='/monitor')
            except Exception as e:
                logger.error(f"WebSocket emit error: {e}")

    # --- Database operations ---

    def _save_flow(self, flow_summary, features):
        """Save completed flow to database."""
        try:
            import database
            database.add_flow(
                src_ip=flow_summary['src_ip'],
                dst_ip=flow_summary['dst_ip'],
                src_port=flow_summary['src_port'],
                dst_port=flow_summary['dst_port'],
                protocol=flow_summary['protocol'],
                duration=flow_summary['duration'],
                total_packets=flow_summary['total_packets'],
                total_bytes=flow_summary['total_bytes'],
                fwd_packets=flow_summary['fwd_packets'],
                bwd_packets=flow_summary['bwd_packets'],
                is_attack=flow_summary['is_attack'],
                attack_type=flow_summary['attack_type'],
                confidence=flow_summary['confidence'],
                is_anomaly=flow_summary['is_anomaly'],
                anomaly_score=flow_summary['anomaly_score'],
                ml_features=json.dumps({k: float(v) if isinstance(v, (int, float, np.floating)) else v
                                        for k, v in features.items()}),
            )
        except Exception as e:
            logger.error(f"Failed to save flow: {e}")

    def _save_alert(self, alert):
        """Save alert to database."""
        try:
            import database
            database.add_alert(
                device_ip=alert['device_ip'],
                alert_type=alert['alert_type'],
                severity=alert['severity'],
                attack_name=alert['attack_name'],
                confidence=alert['confidence'],
                details=json.dumps(alert['details']),
            )
        except Exception as e:
            logger.error(f"Failed to save alert: {e}")

    def _save_block(self, block_data, alert=None):
        """Save block record to database."""
        try:
            import database
            database.add_blocked_device(
                ip_address=block_data['ip'],
                block_reason=block_data.get('reason', ''),
                attack_type=block_data.get('attack_type', ''),
                auto_blocked=block_data.get('auto_blocked', True),
            )
        except Exception as e:
            logger.error(f"Failed to save block: {e}")

    def _save_status(self, status):
        """Save monitor status to database."""
        try:
            import database
            database.update_monitor_status(
                is_running=(status == 'running'),
                interface=self.config.get('interface', ''),
                gateway_ip=self.config.get('gateway_ip', ''),
                target_subnet=','.join(self.config.get('targets', [])),
            )
        except Exception as e:
            logger.error(f"Failed to save status: {e}")

    # --- Public API ---

    def get_status(self):
        """Get comprehensive system status for dashboard."""
        pkt_stats = self.packet_capture.get_stats() if self.packet_capture else {}
        flow_stats = self.flow_builder.get_stats() if self.flow_builder else {}
        ml_stats = self.ml_detector.get_stats()
        block_stats = self.blocker.get_stats()
        arp_status = self.arp_spoofer.get_status() if self.arp_spoofer else {}
        sched_stats = self.scheduler.get_stats() if self.scheduler else {}

        return {
            'running': self.running,
            'config': self.config,
            'packets': pkt_stats,
            'flows': flow_stats,
            'ml': ml_stats,
            'blocking': block_stats,
            'arp': arp_status,
            'scheduler': sched_stats,
            'alert_count': len(self._recent_alerts),
        }

    def get_recent_alerts(self, limit=50):
        with self._lock:
            return list(self._recent_alerts[-limit:])

    def get_recent_flows(self, limit=50):
        with self._lock:
            return list(self._recent_flows[-limit:])

    def block_device(self, ip, reason='Manual block'):
        """Manually block a device."""
        return self.blocker.block(ip, reason=reason, auto=False, confidence=1.0)

    def unblock_device(self, ip):
        """Manually unblock a device."""
        success = self.blocker.unblock(ip)
        if success:
            try:
                import database
                database.deactivate_blocked_device(ip)
            except Exception:
                pass
        return success

    def whitelist_device(self, ip):
        """Add device to whitelist."""
        self.blocker.add_to_whitelist(ip)

    def remove_whitelist(self, ip):
        """Remove device from whitelist."""
        self.blocker.remove_from_whitelist(ip)

    def dismiss_alert(self, alert_index):
        """Dismiss an alert by index."""
        with self._lock:
            if 0 <= alert_index < len(self._recent_alerts):
                self._recent_alerts[alert_index]['dismissed'] = True


# Global instance
import numpy as np
monitor = MonitorManager()

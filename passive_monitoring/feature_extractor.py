"""
Feature Extractor
Extracts 80+ ML-compatible features from network flows.
Compatible with Bot-IoT and UNSW-NB15 research datasets.
"""

import math
import logging
import numpy as np

logger = logging.getLogger(__name__)

# Protocol map for encoding
PROTOCOL_MAP = {
    1: 'icmp',
    6: 'tcp',
    17: 'udp',
}

# Feature names in order – used by ML models
FEATURE_NAMES = [
    # Basic (6)
    'duration', 'protocol', 'src_port', 'dst_port', 'total_fwd_packets', 'total_bwd_packets',
    # Byte counts (6)
    'total_fwd_bytes', 'total_bwd_bytes', 'total_bytes',
    'fwd_bytes_per_pkt', 'bwd_bytes_per_pkt', 'bytes_per_pkt',
    # Packet length stats forward (4)
    'fwd_pkt_len_max', 'fwd_pkt_len_min', 'fwd_pkt_len_mean', 'fwd_pkt_len_std',
    # Packet length stats backward (4)
    'bwd_pkt_len_max', 'bwd_pkt_len_min', 'bwd_pkt_len_mean', 'bwd_pkt_len_std',
    # Packet length stats total (4)
    'pkt_len_max', 'pkt_len_min', 'pkt_len_mean', 'pkt_len_std',
    # Rates (6)
    'flow_packets_per_sec', 'flow_bytes_per_sec',
    'fwd_packets_per_sec', 'bwd_packets_per_sec',
    'fwd_bytes_per_sec', 'bwd_bytes_per_sec',
    # IAT forward (5)
    'fwd_iat_total', 'fwd_iat_mean', 'fwd_iat_std', 'fwd_iat_max', 'fwd_iat_min',
    # IAT backward (5)
    'bwd_iat_total', 'bwd_iat_mean', 'bwd_iat_std', 'bwd_iat_max', 'bwd_iat_min',
    # IAT total (5)
    'flow_iat_total', 'flow_iat_mean', 'flow_iat_std', 'flow_iat_max', 'flow_iat_min',
    # TCP flags (8)
    'fin_flag_count', 'syn_flag_count', 'rst_flag_count', 'psh_flag_count',
    'ack_flag_count', 'urg_flag_count', 'ece_flag_count', 'cwr_flag_count',
    # PSH/URG per direction (4)
    'fwd_psh_flags', 'bwd_psh_flags', 'fwd_urg_flags', 'bwd_urg_flags',
    # Ratios (4)
    'down_up_ratio', 'fwd_bwd_pkt_ratio', 'fwd_bwd_byte_ratio', 'pkt_size_avg',
    # Active/Idle (8)
    'active_mean', 'active_std', 'active_max', 'active_min',
    'idle_mean', 'idle_std', 'idle_max', 'idle_min',
    # Derived (5)
    'fwd_header_length', 'bwd_header_length',
    'pkt_len_variance', 'fwd_seg_size_avg', 'bwd_seg_size_avg',
]


def _safe_mean(lst):
    return float(np.mean(lst)) if lst else 0.0

def _safe_std(lst):
    return float(np.std(lst)) if len(lst) > 1 else 0.0

def _safe_max(lst):
    return float(max(lst)) if lst else 0.0

def _safe_min(lst):
    return float(min(lst)) if lst else 0.0

def _safe_sum(lst):
    return float(sum(lst)) if lst else 0.0

def _safe_var(lst):
    return float(np.var(lst)) if lst else 0.0

def _safe_div(a, b):
    return float(a / b) if b != 0 else 0.0


def extract_features(flow_data):
    """
    Extract 80+ ML features from a completed flow dictionary.

    Args:
        flow_data: dict from Flow.to_dict()

    Returns:
        dict with feature_name -> value mapping, plus metadata
    """
    duration = flow_data['duration']
    fwd_pkts = flow_data['fwd_packets']
    bwd_pkts = flow_data['bwd_packets']
    total_pkts = flow_data['total_packets']
    fwd_bytes = flow_data['fwd_bytes']
    bwd_bytes = flow_data['bwd_bytes']
    total_bytes = flow_data['total_bytes']

    fwd_lens = flow_data['fwd_pkt_lengths']
    bwd_lens = flow_data['bwd_pkt_lengths']
    all_lens = fwd_lens + bwd_lens

    fwd_iats = flow_data['fwd_iats']
    bwd_iats = flow_data['bwd_iats']
    all_iats = fwd_iats + bwd_iats

    active_times = flow_data.get('active_times', [])
    idle_times = flow_data.get('idle_times', [])

    # TCP flag counts from flow
    fin_c = flow_data.get('fin_count', 0)
    syn_c = flow_data.get('syn_count', 0)
    rst_c = flow_data.get('rst_count', 0)
    ack_c = flow_data.get('ack_count', 0)
    fwd_flags = flow_data.get('tcp_flags_fwd', 0)
    bwd_flags = flow_data.get('tcp_flags_bwd', 0)

    psh_c = flow_data.get('fwd_psh_count', 0) + flow_data.get('bwd_psh_count', 0)
    urg_c = flow_data.get('fwd_urg_count', 0) + flow_data.get('bwd_urg_count', 0)
    ece_c = 1 if (fwd_flags & 0x40 or bwd_flags & 0x40) else 0
    cwr_c = 1 if (fwd_flags & 0x80 or bwd_flags & 0x80) else 0

    features = {
        # --- Basic ---
        'duration': duration,
        'protocol': flow_data['protocol'],
        'src_port': flow_data['src_port'],
        'dst_port': flow_data['dst_port'],
        'total_fwd_packets': fwd_pkts,
        'total_bwd_packets': bwd_pkts,

        # --- Byte counts ---
        'total_fwd_bytes': fwd_bytes,
        'total_bwd_bytes': bwd_bytes,
        'total_bytes': total_bytes,
        'fwd_bytes_per_pkt': _safe_div(fwd_bytes, fwd_pkts),
        'bwd_bytes_per_pkt': _safe_div(bwd_bytes, bwd_pkts),
        'bytes_per_pkt': _safe_div(total_bytes, total_pkts),

        # --- Packet length stats (fwd) ---
        'fwd_pkt_len_max': _safe_max(fwd_lens),
        'fwd_pkt_len_min': _safe_min(fwd_lens),
        'fwd_pkt_len_mean': _safe_mean(fwd_lens),
        'fwd_pkt_len_std': _safe_std(fwd_lens),

        # --- Packet length stats (bwd) ---
        'bwd_pkt_len_max': _safe_max(bwd_lens),
        'bwd_pkt_len_min': _safe_min(bwd_lens),
        'bwd_pkt_len_mean': _safe_mean(bwd_lens),
        'bwd_pkt_len_std': _safe_std(bwd_lens),

        # --- Packet length stats (total) ---
        'pkt_len_max': _safe_max(all_lens),
        'pkt_len_min': _safe_min(all_lens),
        'pkt_len_mean': _safe_mean(all_lens),
        'pkt_len_std': _safe_std(all_lens),

        # --- Rates ---
        'flow_packets_per_sec': _safe_div(total_pkts, duration),
        'flow_bytes_per_sec': _safe_div(total_bytes, duration),
        'fwd_packets_per_sec': _safe_div(fwd_pkts, duration),
        'bwd_packets_per_sec': _safe_div(bwd_pkts, duration),
        'fwd_bytes_per_sec': _safe_div(fwd_bytes, duration),
        'bwd_bytes_per_sec': _safe_div(bwd_bytes, duration),

        # --- IAT forward ---
        'fwd_iat_total': _safe_sum(fwd_iats),
        'fwd_iat_mean': _safe_mean(fwd_iats),
        'fwd_iat_std': _safe_std(fwd_iats),
        'fwd_iat_max': _safe_max(fwd_iats),
        'fwd_iat_min': _safe_min(fwd_iats),

        # --- IAT backward ---
        'bwd_iat_total': _safe_sum(bwd_iats),
        'bwd_iat_mean': _safe_mean(bwd_iats),
        'bwd_iat_std': _safe_std(bwd_iats),
        'bwd_iat_max': _safe_max(bwd_iats),
        'bwd_iat_min': _safe_min(bwd_iats),

        # --- IAT total ---
        'flow_iat_total': _safe_sum(all_iats),
        'flow_iat_mean': _safe_mean(all_iats),
        'flow_iat_std': _safe_std(all_iats),
        'flow_iat_max': _safe_max(all_iats),
        'flow_iat_min': _safe_min(all_iats),

        # --- TCP flags ---
        'fin_flag_count': fin_c,
        'syn_flag_count': syn_c,
        'rst_flag_count': rst_c,
        'psh_flag_count': psh_c,
        'ack_flag_count': ack_c,
        'urg_flag_count': urg_c,
        'ece_flag_count': ece_c,
        'cwr_flag_count': cwr_c,

        # --- PSH/URG per direction ---
        'fwd_psh_flags': flow_data.get('fwd_psh_count', 0),
        'bwd_psh_flags': flow_data.get('bwd_psh_count', 0),
        'fwd_urg_flags': flow_data.get('fwd_urg_count', 0),
        'bwd_urg_flags': flow_data.get('bwd_urg_count', 0),

        # --- Ratios ---
        'down_up_ratio': _safe_div(bwd_bytes, fwd_bytes),
        'fwd_bwd_pkt_ratio': _safe_div(fwd_pkts, bwd_pkts),
        'fwd_bwd_byte_ratio': _safe_div(fwd_bytes, bwd_bytes),
        'pkt_size_avg': _safe_div(total_bytes, total_pkts),

        # --- Active/Idle ---
        'active_mean': _safe_mean(active_times),
        'active_std': _safe_std(active_times),
        'active_max': _safe_max(active_times),
        'active_min': _safe_min(active_times),
        'idle_mean': _safe_mean(idle_times),
        'idle_std': _safe_std(idle_times),
        'idle_max': _safe_max(idle_times),
        'idle_min': _safe_min(idle_times),

        # --- Derived ---
        'fwd_header_length': fwd_pkts * 20,   # Estimated TCP/IP header
        'bwd_header_length': bwd_pkts * 20,
        'pkt_len_variance': _safe_var(all_lens),
        'fwd_seg_size_avg': _safe_mean(fwd_lens),
        'bwd_seg_size_avg': _safe_mean(bwd_lens),
    }

    # Metadata (not used as ML features, but useful for storage/display)
    metadata = {
        'src_ip': flow_data['src_ip'],
        'dst_ip': flow_data['dst_ip'],
        'flow_key': flow_data['flow_key'],
        'start_time': flow_data['start_time'],
        'end_time': flow_data['end_time'],
    }

    return features, metadata


def features_to_vector(features):
    """
    Convert features dict to ordered numpy array matching FEATURE_NAMES.
    Used for ML model input.
    """
    return np.array([features.get(name, 0.0) for name in FEATURE_NAMES], dtype=np.float64)


def get_feature_names():
    """Return ordered list of feature names."""
    return list(FEATURE_NAMES)

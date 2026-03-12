"""
UNSW-NB15 Dataset Loader & Feature Mapper

Loads the real UNSW-NB15 research dataset (175K+ labeled network flows from
UNSW Canberra Cyber Range Lab) and provides feature mapping between the
dataset's 42 numeric features and our live feature extractor's 74 features.

Dataset citation:
  Moustafa, N. & Slay, J. (2015). "UNSW-NB15: a comprehensive data set for
  network intrusion detection systems." MilCIS 2015, IEEE.

Attack classes: Normal, Generic, Exploits, Fuzzers, DoS, Reconnaissance,
                Analysis, Backdoor, Shellcode, Worms
"""

import os
import logging
import numpy as np
import pandas as pd

logger = logging.getLogger(__name__)

DATASET_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'datasets')
TRAINING_CSV = os.path.join(DATASET_DIR, 'UNSW_NB15_training-set.csv')
TESTING_CSV = os.path.join(DATASET_DIR, 'UNSW_NB15_testing-set.csv')

# Protocol name → number mapping
PROTO_MAP = {
    'tcp': 6, 'udp': 17, 'icmp': 1, 'arp': 0,
    'ospf': 89, 'igmp': 2, 'sctp': 132, 'gre': 47,
    'rtp': 0, 'any': 0,
}

# Service name → numeric encoding (top services, rest = 0)
SERVICE_MAP = {
    '-': 0, 'http': 1, 'ftp': 2, 'ftp-data': 3, 'smtp': 4,
    'pop3': 5, 'dns': 6, 'ssh': 7, 'dhcp': 8, 'ssl': 9,
    'snmp': 10, 'irc': 11, 'radius': 12,
}

# State → numeric encoding
STATE_MAP = {
    'FIN': 1, 'INT': 2, 'CON': 3, 'REQ': 4, 'RST': 5,
    'ACC': 6, 'CLO': 7, 'ECO': 8, 'PAR': 9, 'URN': 10,
    'no': 11, 'ECR': 12, 'TXD': 13, 'MAS': 14,
}

# The 42 numeric feature columns used by the UNSW-NB15 model (after encoding)
UNSW_FEATURE_COLS = [
    'dur', 'proto_enc', 'service_enc', 'state_enc',
    'spkts', 'dpkts', 'sbytes', 'dbytes', 'rate',
    'sttl', 'dttl', 'sload', 'dload',
    'sloss', 'dloss', 'sinpkt', 'dinpkt',
    'sjit', 'djit',
    'swin', 'stcpb', 'dtcpb', 'dwin',
    'tcprtt', 'synack', 'ackdat',
    'smean', 'dmean',
    'trans_depth', 'response_body_len',
    'ct_srv_src', 'ct_state_ttl', 'ct_dst_ltm',
    'ct_src_dport_ltm', 'ct_dst_sport_ltm', 'ct_dst_src_ltm',
    'is_ftp_login', 'ct_ftp_cmd', 'ct_flw_http_mthd',
    'ct_src_ltm', 'ct_srv_dst', 'is_sm_ips_ports',
]

NUM_UNSW_FEATURES = len(UNSW_FEATURE_COLS)

# Map UNSW-NB15 attack categories → our standard labels
ATTACK_LABEL_MAP = {
    'Normal': 'Normal',
    'Generic': 'Generic',
    'Exploits': 'Exploits',
    'Fuzzers': 'Fuzzers',
    'DoS': 'DoS',
    'Reconnaissance': 'Reconnaissance',
    'Analysis': 'Reconnaissance',     # Analysis ≈ Reconnaissance-type probing
    'Backdoor': 'Infiltration',        # Backdoor ≈ Infiltration
    'Shellcode': 'Infiltration',       # Shellcode ≈ Infiltration payload
    'Worms': 'BotNet',                 # Worms ≈ BotNet-like self-propagation
}


def _encode_categorical(df):
    """Encode proto, service, state columns to numeric."""
    df = df.copy()
    df['proto_enc'] = df['proto'].str.lower().str.strip().map(PROTO_MAP).fillna(0).astype(int)
    df['service_enc'] = df['service'].str.strip().map(SERVICE_MAP).fillna(0).astype(int)
    df['state_enc'] = df['state'].str.strip().map(STATE_MAP).fillna(0).astype(int)
    return df


def load_dataset(training_csv=None, testing_csv=None):
    """
    Load and preprocess the UNSW-NB15 dataset.

    Returns:
        X_train: np.ndarray (N_train, 42) feature matrix
        y_train: np.ndarray (N_train,) string labels
        X_test:  np.ndarray (N_test, 42) feature matrix (or None)
        y_test:  np.ndarray (N_test,) string labels (or None)
    """
    train_path = training_csv or TRAINING_CSV
    test_path = testing_csv or TESTING_CSV

    if not os.path.exists(train_path):
        raise FileNotFoundError(
            f"UNSW-NB15 training set not found at {train_path}.\n"
            f"Download it with: kaggle datasets download mrwellsdavid/unsw-nb15 "
            f"-f UNSW_NB15_training-set.csv -p datasets/"
        )

    logger.info(f"Loading UNSW-NB15 training set from {train_path}...")
    df_train = pd.read_csv(train_path)
    logger.info(f"  Training set: {len(df_train)} records, {len(df_train.columns)} columns")

    # Load test set if available
    df_test = None
    if os.path.exists(test_path):
        logger.info(f"Loading UNSW-NB15 testing set from {test_path}...")
        df_test = pd.read_csv(test_path)
        logger.info(f"  Testing set: {len(df_test)} records")

    # Extract labels before preprocessing
    y_train = (
        df_train['attack_cat']
        .fillna('Normal')
        .str.strip()
        .map(ATTACK_LABEL_MAP)
        .fillna('Normal')
        .values
    )

    y_test = None
    if df_test is not None:
        y_test = (
            df_test['attack_cat']
            .fillna('Normal')
            .str.strip()
            .map(ATTACK_LABEL_MAP)
            .fillna('Normal')
            .values
        )

    # Encode categorical features
    df_train = _encode_categorical(df_train)
    if df_test is not None:
        df_test = _encode_categorical(df_test)

    # Select only the numeric feature columns
    X_train = df_train[UNSW_FEATURE_COLS].values.astype(np.float64)
    X_test = df_test[UNSW_FEATURE_COLS].values.astype(np.float64) if df_test is not None else None

    # Replace inf/nan with 0
    X_train = np.nan_to_num(X_train, nan=0.0, posinf=0.0, neginf=0.0)
    if X_test is not None:
        X_test = np.nan_to_num(X_test, nan=0.0, posinf=0.0, neginf=0.0)

    class_dist = pd.Series(y_train).value_counts()
    logger.info(f"  Feature matrix shape: {X_train.shape}")
    logger.info(f"  Class distribution:\n{class_dist.to_string()}")

    return X_train, y_train, X_test, y_test


def map_live_features_to_unsw(features_dict):
    """
    Map features extracted by our live feature_extractor (74 features)
    to the UNSW-NB15's 42-feature format for supervised model prediction.

    This enables the RandomForest trained on UNSW-NB15 data to classify
    live network flows captured by our passive monitor.

    Args:
        features_dict: dict from feature_extractor.extract_features()

    Returns:
        np.ndarray of shape (42,) matching UNSW_FEATURE_COLS order
    """
    duration = features_dict.get('duration', 0)
    fwd_pkts = features_dict.get('total_fwd_packets', 0)
    bwd_pkts = features_dict.get('total_bwd_packets', 0)
    fwd_bytes = features_dict.get('total_fwd_bytes', 0)
    bwd_bytes = features_dict.get('total_bwd_bytes', 0)

    # dur → flow duration
    dur = duration

    # proto_enc → protocol number (already numeric in our extractor)
    proto_enc = int(features_dict.get('protocol', 0))

    # service_enc → infer from dst_port
    dst_port = int(features_dict.get('dst_port', 0))
    port_to_service = {
        80: 1, 8080: 1, 443: 9, 21: 2, 20: 3, 25: 4,
        110: 5, 53: 6, 22: 7, 67: 8, 68: 8, 161: 10, 6667: 11,
    }
    service_enc = port_to_service.get(dst_port, 0)

    # state_enc → infer from TCP flags
    fin_c = features_dict.get('fin_flag_count', 0)
    syn_c = features_dict.get('syn_flag_count', 0)
    rst_c = features_dict.get('rst_flag_count', 0)
    ack_c = features_dict.get('ack_flag_count', 0)

    if fin_c > 0 and ack_c > 0:
        state_enc = 1   # FIN
    elif rst_c > 0:
        state_enc = 5   # RST
    elif syn_c > 0 and ack_c > 0:
        state_enc = 3   # CON (established)
    elif syn_c > 0:
        state_enc = 4   # REQ (SYN sent)
    else:
        state_enc = 2   # INT (intermediate)

    # spkts, dpkts → forward/backward packets
    spkts = fwd_pkts
    dpkts = bwd_pkts

    # sbytes, dbytes → forward/backward bytes
    sbytes = fwd_bytes
    dbytes = bwd_bytes

    # rate → packets per second
    rate = features_dict.get('flow_packets_per_sec', 0)

    # sttl, dttl → TTL (not directly available, use common defaults)
    sttl = 64
    dttl = 64

    # sload, dload → source/dest bits per second
    sload = (fwd_bytes * 8) / max(duration, 0.000001)
    dload = (bwd_bytes * 8) / max(duration, 0.000001)

    # sloss, dloss → packet loss count (not directly measured)
    sloss = 0
    dloss = 0

    # sinpkt, dinpkt → source/dest inter-packet time (milliseconds)
    sinpkt = features_dict.get('fwd_iat_mean', 0) * 1000
    dinpkt = features_dict.get('bwd_iat_mean', 0) * 1000

    # sjit, djit → source/dest jitter (milliseconds)
    sjit = features_dict.get('fwd_iat_std', 0) * 1000
    djit = features_dict.get('bwd_iat_std', 0) * 1000

    # swin, dwin → TCP window size (defaults)
    swin = 255
    dwin = 255

    # stcpb, dtcpb → TCP base sequence numbers (not available)
    stcpb = 0
    dtcpb = 0

    # tcprtt, synack, ackdat → TCP round-trip components (not available)
    tcprtt = 0
    synack = 0
    ackdat = 0

    # smean, dmean → mean packet size per direction
    smean = fwd_bytes / max(fwd_pkts, 1)
    dmean = bwd_bytes / max(bwd_pkts, 1)

    # trans_depth, response_body_len → HTTP-specific (not available)
    trans_depth = 0
    response_body_len = 0

    # ct_* → connection tracking (single-flow analysis, set to 1)
    ct_srv_src = 1
    ct_state_ttl = 1
    ct_dst_ltm = 1
    ct_src_dport_ltm = 1
    ct_dst_sport_ltm = 1
    ct_dst_src_ltm = 1

    # FTP/HTTP features
    is_ftp_login = 1 if dst_port in (20, 21) else 0
    ct_ftp_cmd = 0
    ct_flw_http_mthd = 0

    ct_src_ltm = 1
    ct_srv_dst = 1
    is_sm_ips_ports = 0

    # Build in UNSW_FEATURE_COLS order
    vec = np.array([
        dur, proto_enc, service_enc, state_enc,
        spkts, dpkts, sbytes, dbytes, rate,
        sttl, dttl, sload, dload,
        sloss, dloss, sinpkt, dinpkt,
        sjit, djit,
        swin, stcpb, dtcpb, dwin,
        tcprtt, synack, ackdat,
        smean, dmean,
        trans_depth, response_body_len,
        ct_srv_src, ct_state_ttl, ct_dst_ltm,
        ct_src_dport_ltm, ct_dst_sport_ltm, ct_dst_src_ltm,
        is_ftp_login, ct_ftp_cmd, ct_flw_http_mthd,
        ct_src_ltm, ct_srv_dst, is_sm_ips_ports,
    ], dtype=np.float64)

    assert len(vec) == NUM_UNSW_FEATURES, f"Vector length {len(vec)} != {NUM_UNSW_FEATURES}"
    return vec


def get_dataset_info():
    """Return info about available dataset files."""
    info = {
        'training_exists': os.path.exists(TRAINING_CSV),
        'testing_exists': os.path.exists(TESTING_CSV),
        'dataset_name': 'UNSW-NB15',
        'source': 'UNSW Canberra Cyber Range Lab',
        'num_features': NUM_UNSW_FEATURES,
    }
    if info['training_exists']:
        with open(TRAINING_CSV, 'r') as f:
            info['training_records'] = sum(1 for _ in f) - 1
    return info

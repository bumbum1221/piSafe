import sqlite3
from datetime import datetime
import os
import json
import logging

DB_PATH = 'pisafe.db'

def clear_db():
    """Clear all scan data for a fresh start"""
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    
    cursor.execute('DELETE FROM vulnerabilities')
    cursor.execute('DELETE FROM devices')
    cursor.execute('DELETE FROM scan_progress')
    
    conn.commit()
    conn.close()


def clear_passive_data():
    """Clear all passive monitoring history for a fresh start."""
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    for table in ('flows', 'alerts', 'blocked_devices', 'passive_monitor_status', 'baseline_profiles'):
        try:
            cursor.execute(f'DELETE FROM {table}')
        except sqlite3.OperationalError:
            pass  # table may not exist yet
    conn.commit()
    conn.close()
    logger.info("Passive monitoring history cleared")


logger = logging.getLogger(__name__)

def init_db(fresh_start=True):
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS devices (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip TEXT NOT NULL,
            mac TEXT,
            hostname TEXT,
            os TEXT,
            open_ports TEXT,
            intensity TEXT,
            auth_mode TEXT,
            risk_level TEXT,
            risk_score REAL,
            deep_scan_info TEXT,
            scan_time DATETIME DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    
    try:
        cursor.execute('ALTER TABLE devices ADD COLUMN deep_scan_info TEXT')
    except sqlite3.OperationalError:
        pass
    
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS vulnerabilities (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            device_id INTEGER,
            cve_id TEXT,
            description TEXT,
            severity TEXT,
            score REAL,
            FOREIGN KEY (device_id) REFERENCES devices (id)
        )
    ''')
    
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS scan_progress (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            subnet TEXT NOT NULL,
            intensity TEXT,
            auth_mode TEXT,
            status TEXT DEFAULT 'running',
            progress INTEGER DEFAULT 0,
            current_host TEXT,
            total_hosts INTEGER DEFAULT 0,
            found_devices INTEGER DEFAULT 0,
            error_message TEXT,
            start_time DATETIME DEFAULT CURRENT_TIMESTAMP,
            end_time DATETIME
        )
    ''')

    # ── Passive Monitoring Tables ──

    cursor.execute('''
        CREATE TABLE IF NOT EXISTS flows (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            src_ip TEXT NOT NULL,
            dst_ip TEXT NOT NULL,
            src_port INTEGER,
            dst_port INTEGER,
            protocol INTEGER,
            duration REAL,
            total_packets INTEGER,
            total_bytes INTEGER,
            fwd_packets INTEGER,
            bwd_packets INTEGER,
            is_attack INTEGER DEFAULT 0,
            attack_type TEXT DEFAULT 'Normal',
            attack_confidence REAL DEFAULT 0.0,
            is_anomaly INTEGER DEFAULT 0,
            anomaly_score REAL DEFAULT 0.0,
            ml_features TEXT,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        )
    ''')

    cursor.execute('''
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            device_ip TEXT NOT NULL,
            alert_type TEXT DEFAULT 'attack',
            severity TEXT DEFAULT 'medium',
            attack_name TEXT,
            confidence REAL DEFAULT 0.0,
            details TEXT,
            flow_id INTEGER,
            is_read INTEGER DEFAULT 0,
            is_dismissed INTEGER DEFAULT 0,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (flow_id) REFERENCES flows (id)
        )
    ''')

    cursor.execute('''
        CREATE TABLE IF NOT EXISTS blocked_devices (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip_address TEXT NOT NULL,
            mac_address TEXT,
            hostname TEXT,
            block_reason TEXT,
            attack_type TEXT,
            blocked_at DATETIME DEFAULT CURRENT_TIMESTAMP,
            unblocked_at DATETIME,
            is_active INTEGER DEFAULT 1,
            auto_blocked INTEGER DEFAULT 1,
            alert_id INTEGER,
            FOREIGN KEY (alert_id) REFERENCES alerts (id)
        )
    ''')

    cursor.execute('''
        CREATE TABLE IF NOT EXISTS baseline_profiles (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            device_ip TEXT UNIQUE,
            device_mac TEXT,
            device_type TEXT,
            normal_features TEXT,
            training_samples INTEGER DEFAULT 0,
            training_start DATETIME,
            training_end DATETIME,
            is_trained INTEGER DEFAULT 0,
            last_updated DATETIME DEFAULT CURRENT_TIMESTAMP
        )
    ''')

    cursor.execute('''
        CREATE TABLE IF NOT EXISTS passive_monitor_status (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            is_running INTEGER DEFAULT 0,
            mode TEXT,
            target_subnet TEXT,
            gateway_ip TEXT,
            interface TEXT,
            packets_captured INTEGER DEFAULT 0,
            flows_created INTEGER DEFAULT 0,
            flows_completed INTEGER DEFAULT 0,
            attacks_detected INTEGER DEFAULT 0,
            devices_blocked INTEGER DEFAULT 0,
            started_at DATETIME,
            stopped_at DATETIME,
            last_heartbeat DATETIME DEFAULT CURRENT_TIMESTAMP
        )
    ''')

    # Create indexes for performance
    cursor.execute('CREATE INDEX IF NOT EXISTS idx_flows_src_ip ON flows(src_ip)')
    cursor.execute('CREATE INDEX IF NOT EXISTS idx_flows_dst_ip ON flows(dst_ip)')
    cursor.execute('CREATE INDEX IF NOT EXISTS idx_flows_is_attack ON flows(is_attack)')
    cursor.execute('CREATE INDEX IF NOT EXISTS idx_flows_created ON flows(created_at)')
    cursor.execute('CREATE INDEX IF NOT EXISTS idx_alerts_device_ip ON alerts(device_ip)')
    cursor.execute('CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity)')
    cursor.execute('CREATE INDEX IF NOT EXISTS idx_alerts_created ON alerts(created_at)')
    cursor.execute('CREATE INDEX IF NOT EXISTS idx_blocked_ip ON blocked_devices(ip_address)')
    cursor.execute('CREATE INDEX IF NOT EXISTS idx_blocked_active ON blocked_devices(is_active)')
    
    conn.commit()
    conn.close()
    
    # Clear old data for fresh start
    if fresh_start:
        clear_db()
        clear_passive_data()

def add_device(ip, mac, hostname, os, open_ports, intensity, auth_mode, risk_level, risk_score, deep_scan_info=None):
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    
    cursor.execute('''
        INSERT INTO devices (ip, mac, hostname, os, open_ports, intensity, auth_mode, risk_level, risk_score, deep_scan_info)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ''', (ip, mac, hostname, os, open_ports, intensity, auth_mode, risk_level, risk_score, deep_scan_info))
    
    device_id = cursor.lastrowid
    conn.commit()
    conn.close()
    
    return device_id

def add_vulnerability(device_id, cve_id, description, severity, score):
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    
    cursor.execute('''
        INSERT INTO vulnerabilities (device_id, cve_id, description, severity, score)
        VALUES (?, ?, ?, ?, ?)
    ''', (device_id, cve_id, description, severity, score))
    
    conn.commit()
    conn.close()

def get_all_devices():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    
    cursor.execute('SELECT * FROM devices ORDER BY scan_time DESC')
    devices = cursor.fetchall()
    
    conn.close()
    return devices

def get_device_by_id(device_id):
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    
    cursor.execute('SELECT * FROM devices WHERE id = ?', (device_id,))
    device = cursor.fetchone()
    
    conn.close()
    return device

def get_vulnerabilities_for_device(device_id):
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    
    cursor.execute('SELECT * FROM vulnerabilities WHERE device_id = ?', (device_id,))
    vulnerabilities = cursor.fetchall()
    
    conn.close()
    return vulnerabilities

def get_device_count():
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    
    cursor.execute('SELECT COUNT(*) FROM devices')
    count = cursor.fetchone()[0]
    
    conn.close()
    return count

def get_high_risk_count():
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    
    cursor.execute("SELECT COUNT(*) FROM devices WHERE risk_level IN ('High', 'Critical')")
    count = cursor.fetchone()[0]
    
    conn.close()
    return count

def create_scan_progress(subnet, intensity, auth_mode, total_hosts):
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    
    cursor.execute('''
        INSERT INTO scan_progress (subnet, intensity, auth_mode, total_hosts, status, progress)
        VALUES (?, ?, ?, ?, 'running', 0)
    ''', (subnet, intensity, auth_mode, total_hosts))
    
    scan_id = cursor.lastrowid
    conn.commit()
    conn.close()
    
    return scan_id

def update_scan_progress(scan_id, progress, current_host=None, found_devices=None):
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    
    updates = ['progress = ?']
    params = [progress]
    
    if current_host is not None:
        updates.append('current_host = ?')
        params.append(current_host)
    
    if found_devices is not None:
        updates.append('found_devices = ?')
        params.append(found_devices)
    
    params.append(scan_id)
    
    cursor.execute(f'''
        UPDATE scan_progress 
        SET {', '.join(updates)}
        WHERE id = ?
    ''', params)
    
    conn.commit()
    conn.close()

def complete_scan_progress(scan_id, status='completed', error_message=None):
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    
    cursor.execute('''
        UPDATE scan_progress 
        SET status = ?, end_time = CURRENT_TIMESTAMP, error_message = ?, progress = 100
        WHERE id = ?
    ''', (status, error_message, scan_id))
    
    conn.commit()
    conn.close()

def get_scan_progress(scan_id):
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    
    cursor.execute('SELECT * FROM scan_progress WHERE id = ?', (scan_id,))
    scan = cursor.fetchone()
    
    conn.close()
    return scan

def get_latest_scan_progress():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    
    cursor.execute('SELECT * FROM scan_progress ORDER BY start_time DESC LIMIT 1')
    scan = cursor.fetchone()
    
    conn.close()
    return scan


# ═══════════════════════════════════════════════════════════════
#  PASSIVE MONITORING DATABASE FUNCTIONS
# ═══════════════════════════════════════════════════════════════

# ── Flows ──

def add_flow(src_ip, dst_ip, src_port, dst_port, protocol, duration,
             total_packets, total_bytes, fwd_packets, bwd_packets,
             is_attack=False, attack_type='Normal', confidence=0.0,
             is_anomaly=False, anomaly_score=0.0, ml_features=None):
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute('''
        INSERT INTO flows (src_ip, dst_ip, src_port, dst_port, protocol, duration,
            total_packets, total_bytes, fwd_packets, bwd_packets,
            is_attack, attack_type, attack_confidence, is_anomaly, anomaly_score, ml_features)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ''', (src_ip, dst_ip, src_port, dst_port, protocol, duration,
          total_packets, total_bytes, fwd_packets, bwd_packets,
          1 if is_attack else 0, attack_type, confidence,
          1 if is_anomaly else 0, anomaly_score, ml_features))
    flow_id = cursor.lastrowid
    conn.commit()
    conn.close()
    return flow_id

def get_recent_flows(limit=100, attacks_only=False):
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    if attacks_only:
        cursor.execute('SELECT * FROM flows WHERE is_attack = 1 ORDER BY created_at DESC LIMIT ?', (limit,))
    else:
        cursor.execute('SELECT * FROM flows ORDER BY created_at DESC LIMIT ?', (limit,))
    rows = cursor.fetchall()
    conn.close()
    return rows

def get_flow_stats():
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute('SELECT COUNT(*) FROM flows')
    total = cursor.fetchone()[0]
    cursor.execute('SELECT COUNT(*) FROM flows WHERE is_attack = 1')
    attacks = cursor.fetchone()[0]
    cursor.execute('SELECT COUNT(*) FROM flows WHERE is_anomaly = 1')
    anomalies = cursor.fetchone()[0]
    conn.close()
    return {'total_flows': total, 'attack_flows': attacks, 'anomaly_flows': anomalies}

def cleanup_old_flows(days=7):
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("DELETE FROM flows WHERE created_at < datetime('now', ?)", (f'-{days} days',))
    deleted = cursor.rowcount
    conn.commit()
    conn.close()
    return deleted


# ── Alerts ──

def add_alert(device_ip, alert_type='attack', severity='medium',
              attack_name='', confidence=0.0, details=None, flow_id=None):
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute('''
        INSERT INTO alerts (device_ip, alert_type, severity, attack_name, confidence, details, flow_id)
        VALUES (?, ?, ?, ?, ?, ?, ?)
    ''', (device_ip, alert_type, severity, attack_name, confidence, details, flow_id))
    alert_id = cursor.lastrowid
    conn.commit()
    conn.close()
    return alert_id

def get_recent_alerts(limit=100, unread_only=False):
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    if unread_only:
        cursor.execute('''SELECT * FROM alerts WHERE is_read = 0 AND is_dismissed = 0
                          ORDER BY created_at DESC LIMIT ?''', (limit,))
    else:
        cursor.execute('SELECT * FROM alerts WHERE is_dismissed = 0 ORDER BY created_at DESC LIMIT ?', (limit,))
    rows = cursor.fetchall()
    conn.close()
    return rows

def mark_alert_read(alert_id):
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute('UPDATE alerts SET is_read = 1 WHERE id = ?', (alert_id,))
    conn.commit()
    conn.close()

def dismiss_alert(alert_id):
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute('UPDATE alerts SET is_dismissed = 1 WHERE id = ?', (alert_id,))
    conn.commit()
    conn.close()

def get_alert_counts():
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute('SELECT COUNT(*) FROM alerts')
    total = cursor.fetchone()[0]
    cursor.execute('SELECT COUNT(*) FROM alerts WHERE is_read = 0 AND is_dismissed = 0')
    unread = cursor.fetchone()[0]
    cursor.execute("SELECT COUNT(*) FROM alerts WHERE severity = 'critical' AND is_dismissed = 0")
    critical = cursor.fetchone()[0]
    cursor.execute("SELECT COUNT(*) FROM alerts WHERE severity = 'high' AND is_dismissed = 0")
    high = cursor.fetchone()[0]
    conn.close()
    return {'total': total, 'unread': unread, 'critical': critical, 'high': high}


# ── Blocked Devices ──

def add_blocked_device(ip_address, mac_address=None, hostname=None,
                       block_reason='', attack_type='', auto_blocked=True, alert_id=None):
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    # Check if already actively blocked
    cursor.execute('SELECT id FROM blocked_devices WHERE ip_address = ? AND is_active = 1', (ip_address,))
    if cursor.fetchone():
        conn.close()
        return None
    cursor.execute('''
        INSERT INTO blocked_devices (ip_address, mac_address, hostname, block_reason,
            attack_type, auto_blocked, alert_id)
        VALUES (?, ?, ?, ?, ?, ?, ?)
    ''', (ip_address, mac_address, hostname, block_reason, attack_type,
          1 if auto_blocked else 0, alert_id))
    block_id = cursor.lastrowid
    conn.commit()
    conn.close()
    return block_id

def get_blocked_devices(active_only=True):
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    if active_only:
        cursor.execute('SELECT * FROM blocked_devices WHERE is_active = 1 ORDER BY blocked_at DESC')
    else:
        cursor.execute('SELECT * FROM blocked_devices ORDER BY blocked_at DESC')
    rows = cursor.fetchall()
    conn.close()
    return rows

def deactivate_blocked_device(ip_address):
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute('''UPDATE blocked_devices SET is_active = 0, unblocked_at = CURRENT_TIMESTAMP
                      WHERE ip_address = ? AND is_active = 1''', (ip_address,))
    conn.commit()
    conn.close()

def get_blocked_count():
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute('SELECT COUNT(*) FROM blocked_devices WHERE is_active = 1')
    count = cursor.fetchone()[0]
    conn.close()
    return count


# ── Monitor Status ──

def update_monitor_status(is_running, interface='', gateway_ip='', target_subnet=''):
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute('SELECT id FROM passive_monitor_status ORDER BY id DESC LIMIT 1')
    row = cursor.fetchone()
    if row:
        if is_running:
            cursor.execute('''UPDATE passive_monitor_status SET is_running = 1, interface = ?,
                gateway_ip = ?, target_subnet = ?, started_at = CURRENT_TIMESTAMP,
                last_heartbeat = CURRENT_TIMESTAMP WHERE id = ?''',
                (interface, gateway_ip, target_subnet, row[0]))
        else:
            cursor.execute('''UPDATE passive_monitor_status SET is_running = 0,
                stopped_at = CURRENT_TIMESTAMP, last_heartbeat = CURRENT_TIMESTAMP
                WHERE id = ?''', (row[0],))
    else:
        cursor.execute('''INSERT INTO passive_monitor_status
            (is_running, interface, gateway_ip, target_subnet, started_at)
            VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP)''',
            (1 if is_running else 0, interface, gateway_ip, target_subnet))
    conn.commit()
    conn.close()

def get_monitor_status():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    cursor.execute('SELECT * FROM passive_monitor_status ORDER BY id DESC LIMIT 1')
    row = cursor.fetchone()
    conn.close()
    return row

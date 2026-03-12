from flask import Flask, render_template, request, redirect, url_for, flash, send_file, jsonify, Response, stream_with_context
from flask_socketio import SocketIO, emit
from flask_cors import CORS
import database
from active_scan.scanner import scan_network
from active_scan.cve_lookup import lookup_cves_for_device
from active_scan.risk_analyzer import calculate_risk_score, get_risk_level
from reporting.export_report import export_to_csv, export_to_html
from network_utils import get_local_network, get_all_interfaces
import background_scanner
import json
import os
import re
import logging
import time

logging.basicConfig(level=logging.DEBUG)
logger = logging.getLogger(__name__)

app = Flask(__name__)
app.secret_key = os.environ.get('SESSION_SECRET')
if not app.secret_key:
    logger.critical("SESSION_SECRET environment variable must be set for security!")
    raise RuntimeError("SESSION_SECRET environment variable must be set. Generate one with: python -c 'import secrets; print(secrets.token_hex(32))'")

# Enable CORS for Next.js frontend
CORS(app, origins=["http://localhost:3000", "http://127.0.0.1:3000"])

# Initialize Flask-SocketIO
socketio = SocketIO(app, cors_allowed_origins="*", async_mode='threading')

database.init_db()

# Initialize passive monitoring with SocketIO reference
from passive_monitoring.monitor_manager import monitor as passive_monitor
passive_monitor.socketio = socketio

# Add custom Jinja2 filter for JSON parsing
@app.template_filter('fromjson')
def fromjson_filter(value):
    if value:
        try:
            return json.loads(value)
        except (json.JSONDecodeError, TypeError):
            return {}
    return {}

ALLOWED_INTENSITIES = ['Stealth', 'Balanced', 'Aggressive', 'Insane']
ALLOWED_AUTH_MODES = ['Safe Scan', 'Deep Scan']

def validate_subnet(subnet):
    ip_pattern = r'^(\d{1,3}\.){3}\d{1,3}$'
    cidr_pattern = r'^(\d{1,3}\.){3}\d{1,3}/\d{1,2}$'
    ip_range_pattern = r'^(\d{1,3}\.){3}\d{1,3}-\d{1,3}$'
    
    if re.match(ip_pattern, subnet) or re.match(cidr_pattern, subnet) or re.match(ip_range_pattern, subnet):
        parts = subnet.split('/')[0].split('-')[0].split('.')
        if all(0 <= int(part) <= 255 for part in parts):
            if '/' in subnet:
                cidr = int(subnet.split('/')[1])
                if 0 <= cidr <= 32:
                    return True
                return False
            return True
    return False

@app.route('/')
def home():
    try:
        device_count = database.get_device_count()
        high_risk_count = database.get_high_risk_count()
        network_info = get_local_network()
        
        if network_info.get('error'):
            flash(f'Network auto-detection issue: {network_info["error"]}. Please verify the subnet manually.', 'warning')
        
        return render_template('home.html', 
                             device_count=device_count,
                             high_risk_count=high_risk_count,
                             network_info=network_info)
    except Exception as e:
        logger.error(f'Error in home route: {e}', exc_info=True)
        flash('An error occurred loading the page. Please try again.', 'danger')
        return render_template('home.html', 
                             device_count=0,
                             high_risk_count=0,
                             network_info={'subnet': 'N/A', 'ip': 'N/A', 'netmask': 'N/A', 'interface': 'N/A', 'error': str(e)})

@app.route('/scan', methods=['POST'])
def scan():
    subnet = request.form.get('subnet', '127.0.0.1').strip()
    intensity = request.form.get('intensity', 'Balanced')
    auth_mode = request.form.get('auth_mode', 'Safe Scan')
    
    if not subnet:
        flash('Please enter a subnet to scan', 'danger')
        return redirect(url_for('home'))
    
    if not validate_subnet(subnet):
        flash('Invalid subnet format. Please use valid IP address (e.g., 192.168.1.1) or CIDR notation (e.g., 192.168.1.0/24)', 'danger')
        return redirect(url_for('home'))
    
    if intensity not in ALLOWED_INTENSITIES:
        flash('Invalid scan intensity selected', 'danger')
        return redirect(url_for('home'))
    
    if auth_mode not in ALLOWED_AUTH_MODES:
        flash('Invalid authentication mode selected', 'danger')
        return redirect(url_for('home'))
    
    try:
        scan_id = background_scanner.start_scan(subnet, intensity, auth_mode)
        flash(f'Scan started successfully! Tracking ID: {scan_id}', 'info')
        return redirect(url_for('scan_status', scan_id=scan_id))
    except Exception as e:
        logger.error(f'Error starting scan: {e}', exc_info=True)
        flash(f'Error starting scan: {str(e)}', 'danger')
        return redirect(url_for('home'))

@app.route('/scan/status/<int:scan_id>')
def scan_status(scan_id):
    scan = database.get_scan_progress(scan_id)
    if not scan:
        flash('Scan not found', 'danger')
        return redirect(url_for('home'))
    
    return render_template('scan_status.html', scan=scan, scan_id=scan_id)

@app.route('/scan/progress/<int:scan_id>')
def scan_progress(scan_id):
    def generate():
        while True:
            scan = database.get_scan_progress(scan_id)
            if not scan:
                yield f"data: {json.dumps({'error': 'Scan not found'})}\n\n"
                break
            
            data = {
                'progress': scan['progress'],
                'status': scan['status'],
                'current_host': scan['current_host'] or '',
                'found_devices': scan['found_devices'],
                'total_hosts': scan['total_hosts'],
                'error_message': scan['error_message'] or ''
            }
            
            yield f"data: {json.dumps(data)}\n\n"
            
            if scan['status'] in ['completed', 'failed']:
                break
            
            time.sleep(0.5)
    
    return Response(stream_with_context(generate()), mimetype='text/event-stream')

@app.route('/reports')
def reports():
    devices = database.get_all_devices()
    
    devices_with_cve_count = []
    for device in devices:
        device_dict = dict(device)
        vulnerabilities = database.get_vulnerabilities_for_device(device['id'])
        device_dict['cve_count'] = len(vulnerabilities)
        devices_with_cve_count.append(device_dict)
    
    return render_template('reports.html', devices=devices_with_cve_count)

@app.route('/device/<int:device_id>')
def device_detail(device_id):
    device = database.get_device_by_id(device_id)
    if not device:
        flash('Device not found', 'danger')
        return redirect(url_for('reports'))
    
    vulnerabilities = database.get_vulnerabilities_for_device(device_id)
    
    return render_template('scan_detail.html', device=device, vulnerabilities=vulnerabilities)

@app.route('/export/csv')
def export_csv():
    try:
        filename = export_to_csv()
        return send_file(filename, as_attachment=True, download_name=os.path.basename(filename))
    except Exception as e:
        flash(f'Error exporting CSV: {str(e)}', 'danger')
        return redirect(url_for('reports'))

@app.route('/export/html')
def export_html():
    try:
        filename = export_to_html()
        return send_file(filename, as_attachment=True, download_name=os.path.basename(filename))
    except Exception as e:
        flash(f'Error exporting HTML: {str(e)}', 'danger')
        return redirect(url_for('reports'))

@app.route('/topology')
def topology():
    return render_template('topology.html')

@app.route('/api/topology')
def api_topology():
    try:
        devices = database.get_all_devices()
        network_info = get_local_network()
        
        nodes = []
        edges = []
        
        gateway_ip = network_info.get('ip', 'Unknown')
        if gateway_ip == 'N/A' or not gateway_ip:
            gateway_ip = 'Gateway'
        
        nodes.append({
            'id': 'gateway',
            'label': f'Gateway\n{gateway_ip}',
            'type': 'gateway',
            'ip': gateway_ip,
            'shape': 'diamond',
            'color': '#4CAF50',
            'size': 30
        })
        
        for device in devices:
            device_id = f"device_{device['id']}"
            label = f"{device['ip']}\n{device['hostname'] or 'Unknown'}"
            
            color = '#28a745'
            if device['risk_level'] == 'Critical':
                color = '#dc3545'
            elif device['risk_level'] == 'High':
                color = '#fd7e14'
            elif device['risk_level'] == 'Moderate':
                color = '#ffc107'
            
            nodes.append({
                'id': device_id,
                'label': label,
                'type': 'device',
                'ip': device['ip'],
                'mac': device['mac'],
                'os': device['os'],
                'risk_level': device['risk_level'],
                'shape': 'dot',
                'color': color,
                'size': 20
            })
            
            edges.append({
                'from': 'gateway',
                'to': device_id,
                'color': '#999',
                'width': 2
            })
        
        return jsonify({
            'nodes': nodes,
            'edges': edges,
            'network_info': network_info
        })
    except Exception as e:
        logger.error(f'Error in topology API: {e}', exc_info=True)
        return jsonify({
            'error': 'Failed to generate topology',
            'message': str(e),
            'nodes': [],
            'edges': []
        }), 500

@app.route('/debug/interfaces')
def debug_interfaces():
    """Debug route to show all network interfaces"""
    try:
        all_interfaces = get_all_interfaces()
        current_network = get_local_network()
        
        return jsonify({
            'current_network': current_network,
            'all_interfaces': all_interfaces,
            'status': 'success'
        })
    except Exception as e:
        return jsonify({
            'error': str(e),
            'status': 'error'
        }), 500


# ═══════════════════════════════════════════════════════════════
#  PASSIVE MONITORING ROUTES
# ═══════════════════════════════════════════════════════════════

@app.route('/passive')
def passive_dashboard():
    """Main passive monitoring dashboard."""
    network_info = get_local_network()
    interfaces = get_all_interfaces()
    alert_counts = database.get_alert_counts()
    blocked_count = database.get_blocked_count()
    flow_stats = database.get_flow_stats()
    ml_stats = passive_monitor.ml_detector.get_stats()
    return render_template('passive_monitor.html',
                         network_info=network_info,
                         interfaces=interfaces,
                         alert_counts=alert_counts,
                         blocked_count=blocked_count,
                         flow_stats=flow_stats,
                         ml_stats=ml_stats,
                         is_running=passive_monitor.running)

@app.route('/passive/start', methods=['POST'])
def passive_start():
    """Start passive monitoring."""
    if passive_monitor.running:
        flash('Passive monitor is already running', 'warning')
        return redirect(url_for('passive_dashboard'))

    interface = request.form.get('interface', '').strip()
    gateway_ip = request.form.get('gateway_ip', '').strip()
    use_arp = request.form.get('use_arp_spoof') == 'on'
    auto_block = request.form.get('auto_block') == 'on'
    baseline_learning = request.form.get('baseline_learning') == 'on'
    confidence = float(request.form.get('confidence_threshold', 0.7))
    targets_str = request.form.get('targets', '').strip()
    targets = [t.strip() for t in targets_str.split(',') if t.strip()] if targets_str else []

    if not interface:
        flash('Please select a network interface', 'danger')
        return redirect(url_for('passive_dashboard'))

    try:
        passive_monitor.configure(
            interface=interface,
            gateway_ip=gateway_ip,
            targets=targets,
            use_arp_spoof=use_arp,
            auto_block=auto_block,
            confidence_threshold=confidence,
        )
        passive_monitor.config['baseline_learning'] = baseline_learning
        passive_monitor.start()
        flash('Passive monitoring started successfully!', 'success')
    except Exception as e:
        logger.error(f"Failed to start passive monitor: {e}", exc_info=True)
        flash(f'Failed to start: {str(e)}', 'danger')

    return redirect(url_for('passive_dashboard'))

@app.route('/passive/stop', methods=['POST'])
def passive_stop():
    """Stop passive monitoring."""
    try:
        passive_monitor.stop()
        flash('Passive monitoring stopped', 'info')
    except Exception as e:
        logger.error(f"Error stopping passive monitor: {e}")
        flash(f'Error stopping: {str(e)}', 'danger')
    return redirect(url_for('passive_dashboard'))

@app.route('/passive/block', methods=['POST'])
def passive_block_device():
    """Manually block a device."""
    ip = request.form.get('ip', '').strip()
    if not ip:
        return jsonify({'error': 'IP required'}), 400
    result = passive_monitor.block_device(ip, reason='Manual block from dashboard')
    if result:
        database.add_blocked_device(ip_address=ip, block_reason='Manual block', auto_blocked=False)
        return jsonify({'success': True, 'message': f'Blocked {ip}'})
    return jsonify({'error': f'Failed to block {ip}'}), 500

@app.route('/passive/unblock', methods=['POST'])
def passive_unblock_device():
    """Manually unblock a device."""
    ip = request.form.get('ip', '').strip()
    if not ip:
        return jsonify({'error': 'IP required'}), 400
    success = passive_monitor.unblock_device(ip)
    if success:
        database.deactivate_blocked_device(ip)
        return jsonify({'success': True, 'message': f'Unblocked {ip}'})
    return jsonify({'error': f'Failed to unblock {ip}'}), 500

@app.route('/passive/whitelist', methods=['POST'])
def passive_whitelist():
    """Add/remove device from whitelist."""
    ip = request.form.get('ip', '').strip()
    action = request.form.get('action', 'add')
    if not ip:
        return jsonify({'error': 'IP required'}), 400
    if action == 'add':
        passive_monitor.whitelist_device(ip)
        return jsonify({'success': True, 'message': f'Whitelisted {ip}'})
    else:
        passive_monitor.remove_whitelist(ip)
        return jsonify({'success': True, 'message': f'Removed {ip} from whitelist'})

@app.route('/passive/dismiss_alert', methods=['POST'])
def passive_dismiss_alert():
    """Dismiss an alert."""
    alert_id = request.form.get('alert_id', type=int)
    if alert_id:
        database.dismiss_alert(alert_id)
        return jsonify({'success': True})
    return jsonify({'error': 'Alert ID required'}), 400

# ── Passive Monitoring API Endpoints ──

@app.route('/api/passive/status')
def api_passive_status():
    """Get current monitor status."""
    return jsonify(passive_monitor.get_status())

@app.route('/api/passive/alerts')
def api_passive_alerts():
    """Get recent alerts."""
    limit = request.args.get('limit', 50, type=int)
    alerts = database.get_recent_alerts(limit=limit)
    return jsonify([dict(a) for a in alerts])

@app.route('/api/passive/flows')
def api_passive_flows():
    """Get recent flows."""
    limit = request.args.get('limit', 50, type=int)
    attacks_only = request.args.get('attacks_only', 'false').lower() == 'true'
    flows = database.get_recent_flows(limit=limit, attacks_only=attacks_only)
    return jsonify([dict(f) for f in flows])

@app.route('/api/passive/blocked')
def api_passive_blocked():
    """Get blocked devices."""
    devices = database.get_blocked_devices()
    return jsonify([dict(d) for d in devices])

@app.route('/api/passive/stats')
def api_passive_stats():
    """Get comprehensive stats."""
    return jsonify({
        'flow_stats': database.get_flow_stats(),
        'alert_counts': database.get_alert_counts(),
        'blocked_count': database.get_blocked_count(),
        'ml_stats': passive_monitor.ml_detector.get_stats(),
        'is_running': passive_monitor.running,
    })

@app.route('/passive/train', methods=['POST'])
def passive_train_model():
    """Train supervised ML model from uploaded CSV."""
    if 'dataset' not in request.files:
        flash('No dataset file uploaded', 'danger')
        return redirect(url_for('passive_dashboard'))
    
    file = request.files['dataset']
    if file.filename == '':
        flash('No file selected', 'danger')
        return redirect(url_for('passive_dashboard'))

    label_col = request.form.get('label_column', 'label')
    
    upload_path = os.path.join('ml_models', 'uploaded_dataset.csv')
    os.makedirs('ml_models', exist_ok=True)
    file.save(upload_path)

    try:
        result = passive_monitor.ml_detector.train_supervised(upload_path, label_column=label_col)
        if result:
            flash(f'Model trained! Accuracy: {result["accuracy"]:.2%}', 'success')
        else:
            flash('Training failed – check logs', 'danger')
    except Exception as e:
        flash(f'Training error: {str(e)}', 'danger')

    return redirect(url_for('passive_dashboard'))


# ── WebSocket Event Handlers ──

@socketio.on('connect', namespace='/monitor')
def ws_connect():
    """Client connected to passive monitoring WebSocket."""
    logger.info("WebSocket client connected to /monitor")
    emit('connected', {
        'status': 'connected',
        'is_running': passive_monitor.running,
    })

@socketio.on('disconnect', namespace='/monitor')
def ws_disconnect():
    logger.info("WebSocket client disconnected from /monitor")

@socketio.on('request_status', namespace='/monitor')
def ws_request_status():
    """Client requests current status."""
    emit('status_update', passive_monitor.get_status())

@socketio.on('request_alerts', namespace='/monitor')
def ws_request_alerts():
    """Client requests recent alerts."""
    alerts = database.get_recent_alerts(limit=50)
    emit('alerts_list', [dict(a) for a in alerts])

@socketio.on('request_flows', namespace='/monitor')
def ws_request_flows():
    """Client requests recent flows."""
    flows = database.get_recent_flows(limit=50)
    emit('flows_list', [dict(f) for f in flows])


# ═══════════════════════════════════════════════════════════════
#  JSON API ENDPOINTS (for Next.js frontend)
# ═══════════════════════════════════════════════════════════════

@app.route('/api/home')
def api_home():
    """Dashboard summary data."""
    try:
        device_count = database.get_device_count()
        high_risk_count = database.get_high_risk_count()
        network_info = get_local_network()
        return jsonify({
            'device_count': device_count,
            'high_risk_count': high_risk_count,
            'network_info': network_info,
        })
    except Exception as e:
        logger.error(f'Error in api_home: {e}', exc_info=True)
        return jsonify({'error': str(e)}), 500


@app.route('/api/devices')
def api_devices():
    """All devices with CVE counts."""
    try:
        devices = database.get_all_devices()
        result = []
        for d in devices:
            dd = dict(d)
            vulns = database.get_vulnerabilities_for_device(d['id'])
            dd['cve_count'] = len(vulns)
            result.append(dd)
        return jsonify(result)
    except Exception as e:
        logger.error(f'Error in api_devices: {e}', exc_info=True)
        return jsonify({'error': str(e)}), 500


@app.route('/api/devices/<int:device_id>')
def api_device_detail(device_id):
    """Single device + vulnerabilities."""
    try:
        device = database.get_device_by_id(device_id)
        if not device:
            return jsonify({'error': 'Device not found'}), 404
        vulns = database.get_vulnerabilities_for_device(device_id)
        return jsonify({
            'device': dict(device),
            'vulnerabilities': [dict(v) for v in vulns],
        })
    except Exception as e:
        logger.error(f'Error in api_device_detail: {e}', exc_info=True)
        return jsonify({'error': str(e)}), 500


@app.route('/api/scan', methods=['POST'])
def api_scan():
    """Start a scan via JSON."""
    data = request.get_json(force=True) if request.is_json else {}
    subnet = data.get('subnet', '127.0.0.1').strip()
    intensity = data.get('intensity', 'Balanced')
    auth_mode = data.get('auth_mode', 'Safe Scan')

    if not subnet:
        return jsonify({'error': 'Please enter a subnet to scan'}), 400
    if not validate_subnet(subnet):
        return jsonify({'error': 'Invalid subnet format'}), 400
    if intensity not in ALLOWED_INTENSITIES:
        return jsonify({'error': 'Invalid scan intensity'}), 400
    if auth_mode not in ALLOWED_AUTH_MODES:
        return jsonify({'error': 'Invalid auth mode'}), 400

    try:
        scan_id = background_scanner.start_scan(subnet, intensity, auth_mode)
        return jsonify({'scan_id': scan_id})
    except Exception as e:
        logger.error(f'Error starting scan: {e}', exc_info=True)
        return jsonify({'error': str(e)}), 500


@app.route('/api/scan/<int:scan_id>/progress')
def api_scan_progress(scan_id):
    """JSON poll endpoint for scan progress."""
    scan = database.get_scan_progress(scan_id)
    if not scan:
        return jsonify({'error': 'Scan not found'}), 404
    return jsonify({
        'progress': scan['progress'],
        'status': scan['status'],
        'current_host': scan['current_host'] or '',
        'found_devices': scan['found_devices'],
        'total_hosts': scan['total_hosts'],
        'error_message': scan['error_message'] or '',
        'subnet': scan['subnet'],
        'intensity': scan['intensity'],
        'auth_mode': scan['auth_mode'],
    })


@app.route('/api/network/interfaces')
def api_network_interfaces():
    """Network interfaces list."""
    try:
        interfaces = get_all_interfaces()
        network_info = get_local_network()
        return jsonify({
            'interfaces': interfaces,
            'current_network': network_info,
        })
    except Exception as e:
        logger.error(f'Error in api_network_interfaces: {e}', exc_info=True)
        return jsonify({'error': str(e)}), 500


if __name__ == '__main__':
    socketio.run(app, host='0.0.0.0', port=5000, debug=True)

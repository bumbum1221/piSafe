import netifaces
import socket
import logging
import ipaddress

logger = logging.getLogger(__name__)

def get_interface_type(interface_name):
    """Determine interface type based on name patterns"""
    interface_name = interface_name.lower()
    
    # Ethernet interfaces
    if any(pattern in interface_name for pattern in ['eth', 'en', 'eno', 'enp', 'ens']):
        return 'Ethernet'
    # WiFi interfaces  
    elif any(pattern in interface_name for pattern in ['wlan', 'wl', 'wifi', 'wlp']):
        return 'WiFi'
    # Loopback
    elif 'lo' in interface_name:
        return 'Loopback'
    # Virtual/Docker interfaces
    elif any(pattern in interface_name for pattern in ['docker', 'br-', 'veth', 'virbr']):
        return 'Virtual'
    else:
        return 'Unknown'

def get_local_network():
    """Get the primary network interface information with enhanced detection"""
    default_fallback = {
        'subnet': 'N/A',
        'ip': 'N/A',
        'netmask': 'N/A',
        'interface': 'N/A',
        'interface_type': 'Unknown',
        'error': 'Could not detect network'
    }
    
    try:
        # Method 1: Use default gateway (most reliable)
        gateways = netifaces.gateways()
        
        if gateways and 'default' in gateways and netifaces.AF_INET in gateways['default']:
            default_gateway = gateways['default'][netifaces.AF_INET]
            interface = default_gateway[1]
            gateway_ip = default_gateway[0]
            
            logger.info(f"Found default gateway {gateway_ip} via interface {interface}")
            
            addrs = netifaces.ifaddresses(interface)
            
            if netifaces.AF_INET in addrs:
                ip_info = addrs[netifaces.AF_INET][0]
                ip_address = ip_info.get('addr')
                netmask = ip_info.get('netmask')
                
                if ip_address and netmask and not ip_address.startswith('127.'):
                    subnet = calculate_subnet(ip_address, netmask)
                    interface_type = get_interface_type(interface)
                    
                    logger.info(f"Detected {interface_type} network: {subnet} on {interface}")
                    
                    return {
                        'subnet': subnet,
                        'ip': ip_address,
                        'netmask': netmask,
                        'interface': interface,
                        'interface_type': interface_type,
                        'gateway': gateway_ip,
                        'error': None
                    }
        
        # Method 2: Find active non-loopback interfaces
        logger.info("Default gateway method failed, scanning all interfaces...")
        
        active_interfaces = []
        for iface in netifaces.interfaces():
            if get_interface_type(iface) in ['Loopback', 'Virtual']:
                continue
                
            addrs = netifaces.ifaddresses(iface)
            if netifaces.AF_INET in addrs:
                for addr_info in addrs[netifaces.AF_INET]:
                    ip = addr_info.get('addr')
                    netmask = addr_info.get('netmask')
                    
                    if ip and netmask and not ip.startswith('127.') and ip != '0.0.0.0':
                        # Test connectivity
                        if test_connectivity(ip):
                            subnet = calculate_subnet(ip, netmask)
                            interface_type = get_interface_type(iface)
                            
                            active_interfaces.append({
                                'subnet': subnet,
                                'ip': ip,
                                'netmask': netmask,
                                'interface': iface,
                                'interface_type': interface_type,
                                'gateway': 'Unknown',
                                'error': None
                            })
        
        # Prefer Ethernet over WiFi if both available
        if active_interfaces:
            ethernet_interfaces = [iface for iface in active_interfaces if iface['interface_type'] == 'Ethernet']
            if ethernet_interfaces:
                logger.info(f"Using Ethernet interface: {ethernet_interfaces[0]['interface']}")
                return ethernet_interfaces[0]
            else:
                logger.info(f"Using {active_interfaces[0]['interface_type']} interface: {active_interfaces[0]['interface']}")
                return active_interfaces[0]
        
        # Method 3: Socket-based detection as last resort
        logger.info("Interface scanning failed, attempting socket-based detection...")
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(3)
        s.connect(("8.8.8.8", 80))
        local_ip = s.getsockname()[0]
        s.close()
        
        if local_ip and not local_ip.startswith('127.'):
            # Determine likely subnet based on IP class
            ip_obj = ipaddress.IPv4Address(local_ip)
            if ip_obj.is_private:
                ip_parts = local_ip.split('.')
                if ip_parts[0] == '192' and ip_parts[1] == '168':
                    subnet = f"{ip_parts[0]}.{ip_parts[1]}.{ip_parts[2]}.0/24"
                elif ip_parts[0] == '10':
                    subnet = f"{ip_parts[0]}.0.0.0/8"
                elif ip_parts[0] == '172' and 16 <= int(ip_parts[1]) <= 31:
                    subnet = f"{ip_parts[0]}.{ip_parts[1]}.0.0/16"
                else:
                    subnet = f"{ip_parts[0]}.{ip_parts[1]}.{ip_parts[2]}.0/24"
                
                return {
                    'subnet': subnet,
                    'ip': local_ip,
                    'netmask': '255.255.255.0',
                    'interface': 'socket-detected',
                    'interface_type': 'Unknown',
                    'gateway': 'Unknown',
                    'error': None
                }
        
        raise RuntimeError("All detection methods failed")
    
    except Exception as e:
        logger.error(f"Error detecting network: {e}")
        return default_fallback

def test_connectivity(local_ip):
    """Test if an interface has internet connectivity"""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(2)
        s.bind((local_ip, 0))
        s.connect(("8.8.8.8", 80))
        s.close()
        return True
    except:
        return False

def calculate_subnet(ip, netmask):
    """Calculate network subnet from IP and netmask"""
    try:
        network = ipaddress.IPv4Network(f"{ip}/{netmask}", strict=False)
        return str(network)
    except:
        # Fallback to manual calculation
        ip_parts = [int(p) for p in ip.split('.')]
        mask_parts = [int(p) for p in netmask.split('.')]
        
        network_parts = [ip_parts[i] & mask_parts[i] for i in range(4)]
        network_address = '.'.join(map(str, network_parts))
        
        cidr = sum([bin(int(x)).count('1') for x in netmask.split('.')])
        
        return f"{network_address}/{cidr}"

def get_all_interfaces():
    """Get information about all network interfaces"""
    interfaces = []
    
    for iface in netifaces.interfaces():
        interface_type = get_interface_type(iface)
        
        # Skip loopback and virtual interfaces for scanning
        if interface_type in ['Loopback', 'Virtual']:
            continue
            
        addrs = netifaces.ifaddresses(iface)
        if netifaces.AF_INET in addrs:
            for addr in addrs[netifaces.AF_INET]:
                ip = addr.get('addr')
                netmask = addr.get('netmask')
                
                if ip and netmask and not ip.startswith('127.'):
                    subnet = calculate_subnet(ip, netmask)
                    has_connectivity = test_connectivity(ip)
                    
                    interfaces.append({
                        'interface': iface,
                        'interface_type': interface_type,
                        'ip': ip,
                        'netmask': netmask,
                        'subnet': subnet,
                        'active': has_connectivity
                    })
    
    # Sort by preference: Ethernet first, then WiFi, then others
    def sort_key(iface):
        if iface['interface_type'] == 'Ethernet':
            return (0, iface['active'])
        elif iface['interface_type'] == 'WiFi':
            return (1, iface['active'])
        else:
            return (2, iface['active'])
    
    interfaces.sort(key=sort_key, reverse=True)
    return interfaces

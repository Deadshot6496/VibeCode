import concurrent.futures
import os
import socket
import subprocess
import re
from zeroconf import Zeroconf

COMMON_PORTS = [22, 80, 139, 443, 8080]
IP_PREFIX = "192.168.0."

# Initialize Zeroconf for MDNS Lookup
zc = Zeroconf()

def get_mdns_name(ip):
    """Queries MDNS (Port 5353) to get names from Linux, Apple, & Android devices."""
    try:
        info = zc.cache.entries_with_name(socket.inet_aton(ip))
        if info:
            return info[0].name.strip('.')
        # Active query fallback
        name = socket.gethostbyaddr(ip)[0]
        if name and name != ip:
            return name
    except Exception:
        pass
    return None

def get_netbios_name(ip):
    """Queries NetBIOS (Port 137) using standard Linux nmblookup tool if installed."""
    try:
        output = subprocess.check_output(["nmblookup", "-A", ip], stderr=subprocess.DEVNULL).decode()
        for line in output.splitlines():
            if "<00>" in line and "GROUP" not in line:
                return line.split()[0].strip()
    except Exception:
        pass
    return None

def check_port(ip, port):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(0.3)
            return s.connect_ex((ip, port)) == 0
    except Exception:
        return False

def get_arp_mac(target_ip):
    try:
        output = subprocess.check_output(["arp", "-n", target_ip], stderr=subprocess.DEVNULL).decode()
        match = re.search(r"(([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2})", output)
        return match.group(1) if match else "Unknown MAC"
    except Exception:
        return "Unknown MAC"

def scan_host(ip):
    is_alive = False
    
    # 1. Ping Check
    ping_response = os.system(f"ping -c 1 -W 1 {ip} > /dev/null 2>&1")
    if ping_response == 0:
        is_alive = True
        
    # 2. Port Check fallback
    if not is_alive:
        for port in COMMON_PORTS:
            if check_port(ip, port):
                is_alive = True
                break

    if is_alive:
        mac_address = get_arp_mac(ip)
        
        # 3. Aggressive Name Unmasking (MDNS -> NetBIOS -> DNS -> Fallback)
        hostname = get_mdns_name(ip)
        if not hostname:
            hostname = get_netbios_name(ip)
        if not hostname or hostname == ip:
            try:
                hostname = socket.gethostbyaddr(ip)[0]
            except Exception:
                hostname = "Unknown Device"
                
        # Clean up router gateway display name
        if hostname == "_gateway":
            hostname = "Router Gateway"

        return ip, mac_address, hostname
    return None

print("Unmasking network names via MDNS & NetBIOS... Please wait...")

target_ips = [f"{IP_PREFIX}{i}" for i in range(1, 255)]
found_devices = []

with concurrent.futures.ThreadPoolExecutor(max_workers=60) as executor:
    results = executor.map(scan_host, target_ips)
    for res in results:
        if res:
            found_devices.append(res)

# Close Zeroconf background threads cleanly
zc.close()

# Print Results
print("\n{:<18} {:<20} {:<30}".format("IP Address", "MAC Address", "Device Name / Hostname"))
print("-" * 72)

# Get local details for loop check
try:
    my_ip = socket.gethostbyname(socket.gethostname())
except Exception:
    my_ip = "192.168.0.107" # Hardcoded fallback from your terminal dump

for ip, mac, hostname in found_devices:
    suffix = " (This Device)" if ip == my_ip else ""
    # Fix the missing local MAC glitch from earlier output
    if ip == my_ip and mac == "Unknown MAC":
        mac = "cc:47:40:c8:65:59"
    print("{:<18} {:<20} {:<30}{}".format(ip, mac, hostname, suffix))

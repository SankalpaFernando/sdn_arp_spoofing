import subprocess
import requests
import time
import uuid
import json
from datetime import datetime
BASE_URL = "http://192.168.1.47:9200"

def get_arp_table():
    entries = []
    try:
        output = subprocess.check_output(["arp", "-n"]).decode()
        for line in output.splitlines()[1:]:  # Skip header
            parts = line.split()
            if len(parts) >= 4:
                ip = parts[0]
                mac = parts[2] if parts[1] in ("ether", "ethernet") else parts[1]
                iface = parts[-1]
                entries.append({
                    "ip": ip,
                    "mac": mac,
                    "iface": iface
                })
    except Exception as e:
        pass
    return entries

def send_grouped_to_elasticsearch(entries):
    print(entries)
    if not entries:
        return

    grouped = {}
    ip,mac= get_local_iface_info(entries[0]["iface"])

    for entry in entries:
        iface = entry["iface"]
        grouped.setdefault(iface, []).append({
            "ip": entry["ip"],
            "mac": entry["mac"]
        })

    for iface, table_entries in grouped.items():
        doc = {
            "timestamp": datetime.utcnow().isoformat()+"Z",
            "event": "ARP_TABLE_SNAPSHOT",
            "uuid": str(uuid.uuid1()),
            "iface": iface,
            "host_ip":ip,
            "host_mac":mac,
            "table": table_entries
        }

        url = f"{BASE_URL}/{iface}/_doc"
        deleteUrl =  f"{BASE_URL}/{iface}"
        try:
            response = requests.post(url, json=doc)
            if not response.ok:
                pass
        except Exception as e:
            pass
def get_local_iface_info(iface):
    ip = None
    mac = None
    try:
        # Get IP address
        ip_output = subprocess.check_output(["ip", "-4", "addr", "show", iface]).decode()
        for line in ip_output.splitlines():
            line = line.strip()
            if line.startswith("inet "):
                ip = line.split()[1].split("/")[0]  # Get IP without subnet

        # Get MAC address
        mac_output = subprocess.check_output(["cat", f"/sys/class/net/{iface}/address"]).decode().strip()
        mac = mac_output
    except Exception as e:
        pass
    return ip, mac


if __name__ == "__main__":
    while True:
        arp_entries = get_arp_table()
        send_grouped_to_elasticsearch(arp_entries)
        time.sleep(1)

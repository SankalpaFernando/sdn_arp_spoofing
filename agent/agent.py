import redis
import json
import time
import subprocess
import os
STREAM_NAME = "dhcp_stream"
REDIS_HOST = "192.168.1.47"
REDIS_PORT = 6379

def get_interface():
    try:
        route_output = subprocess.check_output(["ip", "route", "get", "8.8.8.8"]).decode()
        for part in route_output.split():
            if part.startswith("dev"):
                return route_output.split()[route_output.split().index("dev") + 1]
    except Exception as e:
        exit(1)



INTERFACE = get_interface()
LAST_ID_FILE = ".last_stream_id"+INTERFACE

def connect_redis():
    return redis.Redis(host=REDIS_HOST, port=REDIS_PORT, decode_responses=True)



def read_last_id():
    if os.path.exists(LAST_ID_FILE):
        with open(LAST_ID_FILE, 'r') as f:
            return f.read().strip()
    return "0"  # read all if nothing recorded

def write_last_id(last_id):
    with open(LAST_ID_FILE, 'w') as f:
        f.write(last_id)

def inject_arp(ip, mac):
    try:
        # Check if already present
        existing = subprocess.check_output(["ip", "neigh", "show", ip]).decode()
        if mac.lower() in existing.lower():
            return
        
        subprocess.run(["ip", "neigh", "replace", ip, "lladdr", mac, "dev", INTERFACE], check=True)
    except subprocess.CalledProcessError as e:
        pass
    except Exception as ex:
        pass
def stream_listener():
    r = connect_redis()
    last_id = read_last_id()

    while True:
        try:
            result = r.xread({STREAM_NAME: last_id}, block=0)
            for stream_name, messages in result:
                for msg_id, fields in messages:
                    json_data = json.dumps(fields, indent=2)
                    print(f"[{msg_id}] {json_data}")

                    ip = fields.get("ip")
                    mac = fields.get("mac")

                    if ip and mac:
                        inject_arp(ip, mac)

                    write_last_id(msg_id)  # persist last seen ID
                    last_id = msg_id       # move cursor forward
        except redis.exceptions.ConnectionError as e:
            time.sleep(5)
        except Exception as ex:
            time.sleep(1)

if __name__ == "__main__":
    if os.geteuid() != 0:
        exit(1)
    stream_listener()


What to do need to find out how to run 
the agent.py 
dbecause for now dhclient ip assigning is getting distrub (even running observer. I think because it install flow rule )
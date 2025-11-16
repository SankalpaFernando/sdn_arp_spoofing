# simple_switch_dhcp_redis.py
from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import MAIN_DISPATCHER, CONFIG_DISPATCHER, set_ev_cls
from ryu.ofproto import ofproto_v1_3
from ryu.lib.packet import packet, ethernet, ipv4, udp, dhcp
import redis
import logging
import os

from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import serialization, hashes

# Configuration (edit as needed)
REDIS_HOST = os.environ.get("REDIS_HOST", "127.0.0.1")
REDIS_PORT = int(os.environ.get("REDIS_PORT", "6379"))
REDIS_DB = int(os.environ.get("REDIS_DB", "0"))
STREAM_NAME = os.environ.get("STREAM_NAME", "dhcp_stream")
PRIVATE_KEY_PATH = os.environ.get("PRIVATE_KEY_PATH", "private_key.pem")
CLEAR_STREAM_ON_START = False  # set True while testing to clear existing stream on start

LOG = logging.getLogger("ryu.app.dhcp_redis")
LOG.setLevel(logging.INFO)


def load_private_key(path):
    if not os.path.exists(path):
        LOG.error("Private key file not found at %s", path)
        return None
    try:
        with open(path, "rb") as f:
            return serialization.load_pem_private_key(f.read(), password=None)
    except Exception as e:
        LOG.exception("Failed to load private key: %s", e)
        return None


class SimpleDHCPRedisSwitch(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super(SimpleDHCPRedisSwitch, self).__init__(*args, **kwargs)
        # MAC learning table: dpid -> {mac: port}
        self.mac_to_port = {}

        # Load signing key
        self.private_key = load_private_key(PRIVATE_KEY_PATH)
        if self.private_key:
            LOG.info("Loaded private key from %s", PRIVATE_KEY_PATH)
        else:
            LOG.warning("No private key loaded — DHCP bindings will NOT be signed")

        # Connect to Redis
        try:
            self.redis = redis.StrictRedis(host=REDIS_HOST, port=REDIS_PORT, db=REDIS_DB, decode_responses=False)
            # Optionally clear stream for testing
            if CLEAR_STREAM_ON_START:
                try:
                    self.redis.delete(STREAM_NAME)
                    LOG.info("Cleared Redis stream %s", STREAM_NAME)
                except Exception:
                    LOG.exception("Failed to clear Redis stream on start")
            # quick ping
            self.redis.ping()
            LOG.info("Connected to Redis %s:%d (db=%d)", REDIS_HOST, REDIS_PORT, REDIS_DB)
        except Exception:
            LOG.exception("Failed to connect to Redis — Redis features disabled")
            self.redis = None

    #
    # Helper: Add a flow
    #
    def add_flow(self, datapath, priority, match, actions, idle_timeout=0, hard_timeout=0):
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        inst = [parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, actions)]
        mod = parser.OFPFlowMod(datapath=datapath, priority=priority,
                                match=match, instructions=inst,
                                idle_timeout=idle_timeout, hard_timeout=hard_timeout)
        datapath.send_msg(mod)

    #
    # When switch connects, install table-miss and DHCP punt rules
    #
    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        datapath = ev.msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        LOG.info("Switch connected: dpid=%s", datapath.id)

        # Table-miss: send to controller
        match = parser.OFPMatch()
        actions = [parser.OFPActionOutput(ofproto.OFPP_CONTROLLER, ofproto.OFPCML_NO_BUFFER)]
        self.add_flow(datapath, 0, match, actions)

        # High-priority match: UDP dst=67 (server) -> send to controller
        # This catches client->server packets (src_port=68 dst_port=67)
        match1 = parser.OFPMatch(eth_type=0x0800, ip_proto=17, udp_dst=67)
        actions1 = [parser.OFPActionOutput(ofproto.OFPP_CONTROLLER, ofproto.OFPCML_NO_BUFFER)]
        self.add_flow(datapath, 200, match1, actions1)

        # High-priority match: UDP src=67 (server -> client) -> send to controller
        match2 = parser.OFPMatch(eth_type=0x0800, ip_proto=17, udp_src=67)
        actions2 = [parser.OFPActionOutput(ofproto.OFPP_CONTROLLER, ofproto.OFPCML_NO_BUFFER)]
        self.add_flow(datapath, 200, match2, actions2)

        LOG.info("Installed DHCP punt rules (UDP 67/68 -> controller) with priority 200")

    #
    # Packet-in handler
    #
    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def packet_in_handler(self, ev):
        msg = ev.msg
        datapath = msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        in_port = msg.match.get('in_port', None)

        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocol(ethernet.ethernet)
        if eth is None:
            return

        dpid = datapath.id
        src_mac = eth.src
        dst_mac = eth.dst

        # Ensure mac table for this dpid
        self.mac_to_port.setdefault(dpid, {})
        # Learn source MAC
        self.mac_to_port[dpid][src_mac] = in_port

        # Debug: list parsed protocols
        try:
            prots = [p.__class__.__name__ for p in pkt.protocols if p]
            LOG.debug("DPID %s in_port=%s protocols=%s", dpid, in_port, prots)
        except Exception:
            pass

        # DHCP detection
        ip_pkt = pkt.get_protocol(ipv4.ipv4)
        udp_pkt = pkt.get_protocol(udp.udp)
        dhcp_pkt = pkt.get_protocol(dhcp.dhcp)
        is_dhcp = False
        if udp_pkt and (udp_pkt.src_port in (67, 68) or udp_pkt.dst_port in (67, 68)):
            is_dhcp = True

        if is_dhcp:
            # Log DHCP meta
            if dhcp_pkt:
                # dhcp.op: 1=request from client, 2=reply from server
                LOG.info("DHCP detected on dpid=%s in_port=%s op=%s yiaddr=%s chaddr=%s src_eth=%s dst_eth=%s",
                         dpid, in_port, getattr(dhcp_pkt, "op", None),
                         getattr(dhcp_pkt, "yiaddr", None),
                         getattr(dhcp_pkt, "chaddr", None),
                         src_mac, dst_mac)

                # If server -> client (op==2) and yiaddr present, sign & push to Redis
                try:
                    yiaddr = getattr(dhcp_pkt, "yiaddr", None)
                    if dhcp_pkt.op == 2 and yiaddr:
                        client_mac = dst_mac  # server replies are sent to client's MAC
                        client_ip = yiaddr

                        entry = {"ip": client_ip, "mac": client_mac}
                        LOG.info("DHCP server reply captured: %s", entry)

                        if self.private_key and self.redis:
                            try:
                                blob = str(entry).encode()
                                signature = self.private_key.sign(
                                    blob,
                                    padding.PSS(
                                        mgf=padding.MGF1(hashes.SHA256()),
                                        salt_length=padding.PSS.MAX_LENGTH
                                    ),
                                    hashes.SHA256()
                                )
                                # Store raw bytes for ip/mac and hex for signature to keep consistent decoding on reader
                                self.redis.xadd(STREAM_NAME, {
                                    "ip": client_ip,
                                    "mac": client_mac,
                                    "signature": signature.hex()
                                })
                                LOG.info("Pushed signed DHCP binding to Redis stream %s: %s -> %s",
                                         STREAM_NAME, client_ip, client_mac)
                                print("Pushed Time:",self.redis.time())
                            except Exception:
                                LOG.exception("Failed to push DHCP binding to Redis")
                        else:
                            LOG.warning("Skipping push to Redis: private_key=%s redis=%s", bool(self.private_key), bool(self.redis))

                except Exception:
                    LOG.exception("Error handling DHCP reply")

            else:
                # UDP on DHCP ports but no parsed DHCP layer
                LOG.info("UDP packet on DHCP ports but dhcp layer not parsed (dpid=%s in_port=%s udp=%s). Protocols: %s",
                         dpid, in_port, getattr(udp_pkt, "src_port", None), [p.__class__.__name__ for p in pkt.protocols if p])

            # For DHCP: do not install flows. Forward the packet out like a normal learning switch (packet_out),
            # so controller sees entire handshake across packets.
            out_port = self.mac_to_port[dpid].get(dst_mac, ofproto.OFPP_FLOOD)
            actions = [parser.OFPActionOutput(out_port)]
            data = None if msg.buffer_id != ofproto.OFP_NO_BUFFER else msg.data
            out = parser.OFPPacketOut(datapath=datapath, buffer_id=msg.buffer_id,
                                      in_port=in_port, actions=actions, data=data)
            datapath.send_msg(out)
            return

        # Non-DHCP: normal learning switch behaviour (install flows)
        out_port = self.mac_to_port[dpid].get(dst_mac, ofproto.OFPP_FLOOD)
        actions = [parser.OFPActionOutput(out_port)]

        # Install flow for known dst to avoid future packet_in
        if out_port != ofproto.OFPP_FLOOD:
            match = parser.OFPMatch(in_port=in_port, eth_src=src_mac, eth_dst=dst_mac)
            # install with moderate priority
            self.add_flow(datapath, 10, match, actions, idle_timeout=300)
            LOG.debug("Installed flow on dpid=%s: %s -> %s (port %s)", dpid, src_mac, dst_mac, out_port)

        # Send packet out (flood or to learned port)
        data = None if msg.buffer_id != ofproto.OFP_NO_BUFFER else msg.data
        out = parser.OFPPacketOut(datapath=datapath, buffer_id=msg.buffer_id,
                                  in_port=in_port, actions=actions, data=data)
        datapath.send_msg(out)

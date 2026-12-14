"""Live packet sensor: sniffs traffic with Scapy and detects various network attacks
using specialized ML models via the DetectionEngine.
"""
import threading
import time
from collections import defaultdict

from scapy.all import sniff, IP, TCP, UDP, ICMP

import config
import os
from core import db
from core.alert_engine import raise_alert
from core.detection_engine import get_engine
from core.explainability import explain_packet_attack
from scapy.all import wrpcap

_lock = threading.Lock()
_windows = defaultdict(list)   # src_ip -> list of packet-feature dicts
_raw_packets = defaultdict(list) # src_ip -> list of scapy packets
_rst_received = defaultdict(int) # ip -> count of RSTs sent back TO it (i.e. its own connection attempts being refused)

def _handle_ip(pkt):
    ip_layer = pkt[IP]
    src_ip = ip_layer.src
    dst_ip = ip_layer.dst
    size = len(pkt)
    dst_port = None
    
    is_syn = False
    is_ack = False
    is_rst = False
    is_icmp = False
    protocol = ip_layer.proto

    if pkt.haslayer(TCP):
        tcp = pkt[TCP]
        dst_port = tcp.dport
        flags = str(tcp.flags)
        is_ack = 'A' in flags
        # A SYN-ACK (both flags set) is a REPLY to someone else's connection
        # attempt, not a new one of this IP's own -- 'S' in flags alone
        # matched both, so a server answering a flood on an open port (SYN
        # -> SYN-ACK) counted as if the server itself were sending SYNs,
        # making it look like the attacker. Only a bare SYN is a real
        # connection attempt this IP is initiating.
        is_syn = 'S' in flags and not is_ack
        is_rst = 'R' in flags
    elif pkt.haslayer(UDP):
        dst_port = pkt[UDP].dport
    elif pkt.haslayer(ICMP):
        is_icmp = True

    with _lock:
        _raw_packets[src_ip].append(pkt)
        _windows[src_ip].append({
            "dst_ip": dst_ip,
            "dst_port": dst_port,
            "size": size,
            "is_syn": is_syn,
            "is_ack": is_ack,
            "is_rst": is_rst,
            "is_icmp": is_icmp,
            "protocol": protocol
        })
        if is_rst:
            # A RST from dst_ip back to src_ip means *src_ip's* connection
            # attempt got refused -- tally it against the original caller
            # (dst_ip here), not the responder, so failed_conn_ratio below
            # actually reflects "how many of my own attempts failed" like
            # the training data expects, instead of always reading 0.0.
            _rst_received[dst_ip] += 1


def _on_packet(pkt):
    try:
        if pkt.haslayer(IP):
            _handle_ip(pkt)
    except Exception as e:
        print(f"[packet_sensor] error processing packet: {e}")

def features_from_window(packets, window_seconds, rst_received_count=0):
    pkt_count = len(packets)
    if pkt_count == 0:
        return {}

    # Only count ports from SYNs (actual connection attempts this IP made),
    # not every packet -- otherwise a machine that's BEING scanned looks
    # like it's scanning too, since each of its RST replies bounces back
    # to a different ephemeral source port the caller picked, not a port
    # this IP chose to probe.
    unique_dst_ports = len({p["dst_port"] for p in packets if p.get("dst_port") is not None and p.get("is_syn")})
    unique_dst_ips = len({p["dst_ip"] for p in packets if p.get("dst_ip")})
    
    syn_count = sum(1 for p in packets if p.get("is_syn"))
    ack_count = sum(1 for p in packets if p.get("is_ack"))
    rst_count = sum(1 for p in packets if p.get("is_rst"))
    icmp_count = sum(1 for p in packets if p.get("is_icmp"))
    
    tcp_pkts = sum(1 for p in packets if p.get("protocol") == 6)
    
    bytes_count = sum(p.get("size", 0) for p in packets)
    avg_size = bytes_count / pkt_count
    
    # Standard deviation calculation safely
    sizes = [p.get("size", 0) for p in packets]
    if len(sizes) > 1:
        mean = sum(sizes) / len(sizes)
        variance = sum((x - mean) ** 2 for x in sizes) / len(sizes)
        pkt_size_std = variance ** 0.5
    else:
        pkt_size_std = 0.0

    icmp_bytes = sum(p.get("size", 0) for p in packets if p.get("is_icmp"))

    return {
        "flow_duration": float(window_seconds),
        "pkt_count": float(pkt_count),
        "pkt_rate": pkt_count / max(window_seconds, 0.001),
        "bytes_count": float(bytes_count),
        "byte_rate": bytes_count / max(window_seconds, 0.001),
        "avg_pkt_size": float(avg_size),
        "pkt_size_std": float(pkt_size_std),
        
        "syn_count": float(syn_count),
        "syn_rate": syn_count / max(window_seconds, 0.001),
        "ack_count": float(ack_count),
        "ack_rate": ack_count / max(window_seconds, 0.001),
        "syn_ack_ratio": (syn_count / ack_count) if ack_count > 0 else float(syn_count),
        "rst_count": float(rst_count),
        "tcp_pkt_rate": tcp_pkts / max(window_seconds, 0.001),
        
        "icmp_count": float(icmp_count),
        "icmp_rate": icmp_count / max(window_seconds, 0.001),
        "icmp_byte_rate": icmp_bytes / max(window_seconds, 0.001),
        
        "unique_dst_ports": float(unique_dst_ports),
        "dst_port_rate": unique_dst_ports / max(window_seconds, 0.001),
        "unique_dst_ips": float(unique_dst_ips),
        "conn_attempt_count": float(syn_count),
        "failed_conn_ratio": (rst_received_count / syn_count) if syn_count > 0 else 0.0
    }

def _prune_old_pcaps(pcap_dir):
    try:
        files = sorted(
            (os.path.join(pcap_dir, f) for f in os.listdir(pcap_dir) if f.endswith(".pcap")),
            key=os.path.getmtime,
        )
        excess = len(files) - config.PCAP_MAX_FILES
        for old_path in files[:max(0, excess)]:
            os.remove(old_path)
    except OSError:
        pass


def _classify_windows_forever():
    engine = get_engine()
    while True:
        time.sleep(config.FLOW_WINDOW_SECONDS)
        with _lock:
            snapshot = _windows.copy()
            raw_snapshot = _raw_packets.copy()
            rst_snapshot = _rst_received.copy()
            _windows.clear()
            _raw_packets.clear()
            _rst_received.clear()

        print(f"Processing {len(snapshot)} IPs in window")
        for src_ip, packets in snapshot.items():
            if not packets:
                continue
            feats = features_from_window(packets, config.FLOW_WINDOW_SECONDS, rst_snapshot.get(src_ip, 0))
            print(f"Extracted features: icmp_count={feats.get('icmp_count')} syn_count={feats.get('syn_count')} "
                  f"unique_dst_ports={feats.get('unique_dst_ports')}")
            
            attack_type, confidence, model_name = engine.predict(feats)
            
            if attack_type != "NORMAL":
                # Save PCAP for Wireshark integration
                pcap_dir = os.path.join("logs", "pcaps")
                os.makedirs(pcap_dir, exist_ok=True)
                pcap_file = os.path.join(pcap_dir, f"{attack_type}_{src_ip}_{int(time.time())}.pcap")
                try:
                    wrpcap(pcap_file, raw_snapshot.get(src_ip, []))
                    print(f"Saved packet capture for Wireshark analysis: {pcap_file}")
                    _prune_old_pcaps(pcap_dir)
                except Exception as e:
                    print(f"Failed to save PCAP: {e}")

                reason = explain_packet_attack(attack_type, feats)
                raise_alert("packet_sensor", attack_type, src_ip,
                            detail=f"{reason} (model={model_name}, conf={confidence:.2f})",
                            features_dict=feats)

def main():
    db.init_db()
    # Try to load models so it fails early if they're missing
    get_engine()
    threading.Thread(target=_classify_windows_forever, daemon=True).start()

    # Exclude NetGuard's OWN control-plane traffic -- the dashboard polls
    # api.app (API_PORT) every ~1s, and the Vite dev servers (5173/5174)
    # carry their own HMR/asset traffic. With no filter, all of that shares
    # src_ip=127.0.0.1 with ShopNest's real attack-response traffic and
    # gets lumped into the same window, giving 127.0.0.1 a non-zero
    # syn_count from nothing more than the dashboard checking for alerts --
    # exactly what got the operator's own machine blocked. Can't filter
    # TO a single port instead (e.g. just WEBAPP_PORT), since port scan
    # detection needs visibility across many different destination ports.
    exclude_ports = [config.API_PORT, 5173, 5174]
    bpf_filter = " and ".join(f"not port {p}" for p in exclude_ports)

    print(f"[packet_sensor] sniffing on interface="
          f"{config.SNIFF_INTERFACE or '(default)'} -- requires admin/root")
    print(f"[packet_sensor] capture filter: {bpf_filter}")
    sniff(prn=_on_packet, store=False, iface=config.SNIFF_INTERFACE, filter=bpf_filter)

if __name__ == "__main__":
    main()




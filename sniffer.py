from scapy.all import sniff, IP, TCP, UDP
import requests
import time
from collections import defaultdict
import threading
import queue

# Dictionary to hold state information for each network flow
# Flow Key: (Source IP, Destination IP, Dest Port, Protocol)
active_flows = defaultdict(lambda: {
    "start_time": None,
    "last_time": None,
    "fwd_packets": 0,
    "total_bytes": 0,
    "packet_lengths": [],
    "bwd_packets": 0,
    "bwd_bytes": 0,
    "fwd_header_length": 0
})

GLOBAL_CALLBACK = None

payload_queue = queue.Queue(maxsize=500)

def payload_worker():
    while True:
        payload = payload_queue.get()
        if GLOBAL_CALLBACK:
            try:
                GLOBAL_CALLBACK(payload)
            except Exception as e:
                print(f"[Sniffer] Callback Error: {e}")
        payload_queue.task_done()

for _ in range(4):
    threading.Thread(target=payload_worker, daemon=True).start()

def set_callback(cb):
    global GLOBAL_CALLBACK
    GLOBAL_CALLBACK = cb

def cleanup_stale_flows():
    """Background task to remove isolated packets that didn't form full flows to prevent memory leak"""
    while True:
        time.sleep(15)
        now = time.time()
        for key in list(active_flows.keys()):
            if key in active_flows and now - active_flows[key]["last_time"] > 10:
                del active_flows[key]

# Start daemon cleanup thread
threading.Thread(target=cleanup_stale_flows, daemon=True).start()

def packet_callback(packet):
    if IP in packet:
        src = packet[IP].src
        dst = packet[IP].dst
        protocol = packet[IP].proto
        
        dport = 0
        header_len = 0
        if TCP in packet:
            dport = packet[TCP].dport
            header_len = packet[TCP].dataofs * 4 if packet[TCP].dataofs else 20
        elif UDP in packet:
            dport = packet[UDP].dport
            header_len = 8
        else:
            return # Only care about TCP/UDP for these features
            
        reverse_key = (dst, src, dport, protocol)
        now = time.time()

        if reverse_key in active_flows:
            flow = active_flows[reverse_key]
            flow["bwd_packets"] += 1
            flow["bwd_bytes"] += len(packet)
            flow["last_time"] = now
            return # Record reverse flow metrics and stop

        flow_key = (src, dst, dport, protocol)
        flow = active_flows[flow_key]
        flow["fwd_packets"] += 1
        flow["total_bytes"] += len(packet)
        flow["packet_lengths"].append(len(packet[IP]))
        flow["fwd_header_length"] += header_len
        
        if flow["start_time"] is None:
            flow["start_time"] = now
        flow["last_time"] = now
        
        duration_s = max(now - flow["start_time"], 0.001)

        # Trigger prediction immediately for highly responsive UI feedback
        if flow["fwd_packets"] >= 1 or tuple(flow["packet_lengths"]) == (1,):
            duration_us = duration_s * 1000000
            fwd_pkts = flow["fwd_packets"]
            total_bytes = flow["total_bytes"]
            pkt_lens = flow["packet_lengths"]
            fwd_hdr_len = flow["fwd_header_length"]
            
            payload = {
                "Destination Port": dport,
                "Flow Duration": duration_us,
                "Total Fwd Packets": fwd_pkts,
                "Total Length of Fwd Packets": total_bytes,
                "Fwd Packet Length Mean": sum(pkt_lens) / len(pkt_lens),
                "Flow Bytes/s": total_bytes / duration_s,
                "Flow Packets/s": fwd_pkts / duration_s,
                "Fwd Header Length": fwd_hdr_len
            }
            
            # Send payload into queue for daemon workers
            if not payload_queue.full():
                payload_queue.put(payload)
            
            # Reset flow stats so we can catch subsequent changes in same connection
            del active_flows[flow_key]

def start_sniffer():
    print("Listening to your real network interface...")
    print("Note: Run with Administrative privileges if capturing fails.")
    sniff(prn=packet_callback, store=0)

if __name__ == "__main__":
    print("==============================================")
    print(" Cyber Threat System :: Real-Time Sniffer ")
    print("==============================================")
    print("Listening to your real network interface...")
    print("Note: Run with Administrative privileges if capturing fails.")
    
    # Start sniffing
    sniff(prn=packet_callback, store=False)

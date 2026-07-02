import time, struct
from scapy.all import sniff, IPv6, UDP, Raw

PORT = 5678  # 你 sender 的 dport
IFACE = "h2-eth0"  # 你要抓哪張介面，或改成 "any"

# 統計狀態
win_bytes = 0
win_pkts = 0
win_reorder = 0

min_seq = None
max_seq = -1
recv_seqs = 0

t0 = time.time()
last_print = t0

def handle(pkt):
    global win_bytes, win_pkts, win_reorder
    global min_seq, max_seq, recv_seqs, last_print

    if not (pkt.haslayer(IPv6) and pkt.haslayer(UDP) and pkt.haslayer(Raw)):
        return
    if pkt[UDP].dport != PORT:
        return

    payload = bytes(pkt[Raw].load)
    if len(payload) < 12:  # 4(seq)+8(ts)
        return

    seq, ts_ns = struct.unpack("!IQ", payload[:12])  # network byte order
    recv_seqs += 1

    if min_seq is None:
        min_seq = seq
    if seq > max_seq:
        max_seq = seq
    else:
        # 簡單定義：seq 小於目前 max_seq → out-of-order
        win_reorder += 1

    win_pkts += 1
    win_bytes += len(payload)  # 你也可以改成 len(pkt) 算 L2/L3

    now = time.time()
    if now - last_print >= 1.0:
        duration = now - last_print
        mbps = (win_bytes * 8) / (duration * 1e6)

        expected = (max_seq - min_seq + 1) if (min_seq is not None and max_seq >= 0) else 0
        loss_pkts = expected - recv_seqs
        loss_rate = (loss_pkts / expected * 100) if expected > 0 else 0.0

        print(f"[{time.strftime('%H:%M:%S')}] "
              f"Mbps={mbps:.2f}  pkts={win_pkts}  reorder={win_reorder}  "
              f"expected={expected} recv={recv_seqs} loss={loss_rate:.2f}%")

        # reset window counters
        win_bytes = 0
        win_pkts = 0
        win_reorder = 0
        last_print = now

print("Listening...")
sniff(iface=IFACE, store=False, prn=handle, filter=f"ip6 and udp and port {PORT}")


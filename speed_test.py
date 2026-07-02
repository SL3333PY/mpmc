from scapy.all import IPv6, UDP, Raw, conf
import time
import struct

dst_ip = "2001:db8::2"
iface = "h1-eth0"

prefix = 0x1
selector = 0xA
fixed_high_bits = ((prefix & 0xF) << 16) | ((selector & 0xF) << 12)

dport = 5678
sport = 1234
payload_len = 1000
test_duration = 10.0

HDR_FMT = "!IQIH"
HDR_LEN = struct.calcsize(HDR_FMT)
assert payload_len >= HDR_LEN

def run_speed_test():
    sock = conf.L3socket(iface=iface)

    print(f"Send to {dst_ip} via {iface}, UDP {sport}->{dport}, payload={payload_len}B")

    seq = 0
    start = time.perf_counter()

    while True:
        now = time.perf_counter()
        if now - start >= test_duration:
            break

        dyn = seq & 0xFFF
        flow_label = (fixed_high_bits | dyn) & 0xFFFFF  # 20-bit

        ts_ns = time.time_ns()
        hdr = struct.pack(HDR_FMT, seq, ts_ns, flow_label, dyn)
        pad = b"X" * (payload_len - HDR_LEN)

        # ✅ 這裡把 fl 寫進 IPv6 header
        pkt = IPv6(dst=dst_ip, fl=flow_label) / UDP(sport=sport, dport=dport) / Raw(load=hdr + pad)

        sock.send(pkt)
        seq += 1

    total = time.perf_counter() - start
    print(f"Sent calls: {seq}, time={total:.3f}s, approx pps={seq/total:.1f}, offered Mbps={(seq*payload_len*8)/(total*1e6):.2f}")

if __name__ == "__main__":
    run_speed_test()

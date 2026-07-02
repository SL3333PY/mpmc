
#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
NFQUEUE UDP Flow-Label Rewriter (IPv6)
- 只改 UDP
- 只改指定 dst IPv6 + dst port（避免誤改其他 UDP）
- 每包遞增 Flow Label 的低 12-bit Dynamic Variation Field (0..4095)
- 固定高 8-bit Prefix/Path 欄位（bits 19..12）
- 讓 UDP checksum 重算
- 避免每包 print（改成每 N 包印一次）
"""

from netfilterqueue import NetfilterQueue
from scapy.all import IPv6, UDP

# ===== 你要改的目標（依你的環境調整）=====
TARGET_DST6  = "2001:db8::2"   # 接收端 IPv6
TARGET_DPORT = 5001         # iperf3 UDP 預設 5201；若 iperf2 多為 5001

# ===== Flow Label 格式（20 bits）=====
# 例：Prefix Field=0xA, Path Selector=0x1 -> 高 8 bits = 0xA1
FIXED_HIGH8 = 0xA1            # bits 19..12
FIXED_BITS  = (FIXED_HIGH8 & 0xFF) << 12

# ===== 統計/印出頻率 =====
PRINT_EVERY = 10000

counter = 0

def process_packet(pkt):
    global counter

    data = pkt.get_payload()

    # 解析 IPv6；失敗就直接放行
    try:
        ipv6 = IPv6(data)
    except Exception:
        pkt.accept()
        return

    # 只處理 UDP：IPv6 Next Header = 17
    # （比 haslayer 更快，且避免做太多解析）
    if ipv6.nh != 17:
        pkt.accept()
        return

    # Scapy 取 UDP layer（此時 nh=17，通常可直接取）
    try:
        udp = ipv6[UDP]
    except Exception:
        pkt.accept()
        return

    # 嚴格過濾：只改你要的那條 UDP 流
    if ipv6.dst != TARGET_DST6 or udp.dport != TARGET_DPORT:
        pkt.accept()
        return

    # Dynamic Variation Field: 低 12 bits 遞增
    dynamic_val = counter & 0xFFF  # 0..4095

    # 組合 20-bit Flow Label（保險 mask）
    ipv6.fl = (FIXED_BITS | dynamic_val) & 0xFFFFF

    counter += 1
    print(counter)
    # 讓 UDP checksum 重算（避免少數情境 checksum 不一致）
    udp.chksum = None

    # 降低 I/O 開銷
    if (counter % PRINT_EVERY) == 0:
        print(f"[NFQ] modified UDP packets: {counter}, last_fl=0x{ipv6.fl:05x}")

    # 回寫封包
    pkt.set_payload(bytes(ipv6))
    pkt.accept()


def main():
    print("[NFQ] Starting... (UDP-only IPv6 Flow Label rewriter)")
    print(f"[NFQ] Match: dst={TARGET_DST6}, dport={TARGET_DPORT}")
    print(f"[NFQ] Fixed high8=0x{FIXED_HIGH8:02x} -> FIXED_BITS=0x{FIXED_BITS:05x}")

    nfq = NetfilterQueue()
    nfq.bind(100, process_packet)

    try:
        nfq.run()
    except KeyboardInterrupt:
        pass
    finally:
        nfq.unbind()
        print("\n[NFQ] Stopped.")


if __name__ == "__main__":
    main()



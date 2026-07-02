from netfilterqueue import NetfilterQueue
from scapy.all import IPv6, UDP
import os

# 定義固定欄位 (依照你的圖片設計)
# 假設 Prefix Field = 0xA, Path Selector = 0x1 -> 高 8 bits 為 0xA1
FIXED_BITS = 0xA1 << 12 
counter = 0

def process_packet(pkt):
    global counter
    # 取得封包內容並轉換為 Scapy 物件
    data = pkt.get_payload()
    ipv6_pkt = IPv6(data)

    if ipv6_pkt.haslayer(UDP):
        # 1. 確保只變動低 12 位的 Dynamic Variation Field (0-4095)
        dynamic_val = counter % 4096
        
        # 2. 組合新的 Flow Label
        # FIXED_BITS 佔據 19-12 bit, dynamic_val 佔據 11-0 bit
        ipv6_pkt.fl = FIXED_BITS | dynamic_val
        
        # 3. 遞增計數器以實現真正的 Per-packet 變化
        counter += 1
        print(counter)
        
        # 4. 更新封包 Payload 並放行
        pkt.set_payload(bytes(ipv6_pkt))
    
    pkt.accept()

print("NFQueue 啟動中... 正在處理 iperf 封包並修改 Dynamic Variation Field")
nfqueue = NetfilterQueue()

nfqueue.bind(100, process_packet)
try:
    nfqueue.run()
    print('1')
except KeyboardInterrupt:
    nfqueue.unbind()
    print('2')

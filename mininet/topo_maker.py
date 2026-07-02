from mininet.cli import CLI
from mininet.log import setLogLevel
from mininet.net import Mininet
from mininet.topo import Topo
from mininet.node import RemoteController, OVSSwitch
from mininet.link import TCLink,Intf
from ssh_connect import sshd
import json
import argparse
import os
import subprocess

file_folder = "/home/canlab/mpmc/mininet"

class TopologyMaker(Topo):
    def __init__(self, topology_data):
        super(TopologyMaker, self).__init__()
        self.myhosts = []
        self.myswitches = []
        self.mynodes = None
        self.mylinks = None
        self.host_ipv6 = {}
        self.ssh_sw = None

        # 讀取拓撲
        self.mynodes = topology_data["nodes"]
        self.mylinks = topology_data["links"]
        self.set_nodes(self.mynodes)

        self.create_topology()

    def set_nodes(self, nodes):
        """ 根據節點名稱將它們分類為 Host 或 Switch """
        for node in nodes:
            if node["name"].startswith('h'):
                self.myhosts.append(node["name"])
                if "ipv6" in node:
                    self.host_ipv6[node["name"]] = node["ipv6"]  # 儲存 IPv6 地址
            elif node["name"].startswith('s'):
                self.myswitches.append(node["name"])
    
    def create_topology(self, **kwargs):
        """ 根據讀取的 JSON 拓撲建立 Mininet 拓撲 """
        nodes = {}

        # 創建主機，並配置 MAC 和 IPv6
        for host in self.myhosts:
            host_id = int(host[1:])  # 提取 hX 的數字
            mac = f"00:00:00:00:00:{host_id:02d}"
            nodes[host] = self.addHost(host, mac=mac, ip=None)  # 先不設 IPv4
            # nodes[host] = self.addHost(host, mac=mac)  # 設定 IPv4

        # 創建交換機
        for sw in self.myswitches:
            nodes[sw] = self.addSwitch(sw, cls=OVSSwitch, protocols="OpenFlow15")

        # 建立鏈接
        for info in self.mylinks:
            src, dst = info["link"].split("-")
            if "bw" in info:
                bw = info["bw"]
                self.addLink(nodes[src], nodes[dst], bw=bw, max_queue_size=1000)
            else:
                self.addLink(nodes[src], nodes[dst])

def start_netfilterqueue(net):

    for host in net.hosts:

        host.cmd("killall iperf")
        host.cmd("ip6tables -F OUTPUT")

        print(f"Start NetFilterQueue on {host}")
        print(f"Start Iperf Server in each host:{host}")

        for i in range(5001, 5016, 1):
            host.cmd(f"ip6tables -A OUTPUT -p udp --dport {i} -j NFQUEUE --queue-num 1")
            # host.cmd(f"ip6tables -t mangle -A POSTROUTING -p udp -j CHECKSUM --checksum-fill")
            # host.cmd(f"ip6tables -A OUTPUT -p udp --dport {i} -j NFQUEUE --queue-balance 0:3")
            # host.cmd(f"nohup iperf -s -u -V -p {i} > /dev/null 2>&1 &")

        # host.cmd(f"setsid python3 /home/user/mininet/custom/modify_flabel.py > /dev/null 2>&1 &")
        host.cmd(f"setsid python3 {file_folder}/modify_flabel_one_iperf.py > /dev/null 2>&1 &")
        # host.cmd(f"setsid python3 {file_folder}/modify_flabel_test.py > /dev/null 2>&1 &")
        # host.cmd(f"setsid python3 {file_folder}/modify_flabel_multithread.py > /dev/null 2>&1 &")

def start_bpf(net):
    for host in net.hosts:
        print(f"Start BPF filter in each host:{host}")

        # 使用 bpffs 不要使用 bpf，不然 mkdir 不會成功
        host.cmd(f"mount bpffs -t bpf /sys/fs/bpf")
        host.cmd(f"mkdir -p /sys/fs/bpf/tc")

        host.cmd(f"tc qdisc add dev {host.defaultIntf()} clsact")
        host.cmd(f"tc filter add dev {host.defaultIntf()} ingress bpf da obj {file_folder}/eBPF/tree_label_kern.o sec classifier")

        host.cmd(f"python {file_folder}/eBPF/initial_tree_state.py")

def clear_netfilterqueue(net):
    
    for host in net.hosts:
        host.cmd("killall iperf")
        host.cmd("ip6tables -F OUTPUT")
        host.cmd("ip6tables -t mangle -F POSTROUTING")

def create_nftable(net):

    table_name = "myfilter"
    chain_name = "prerouting"

    for host in net.hosts:
        host.cmd(f"nft add table ip6 {table_name}")
        # mynat 是 nftable name
        # prerouting 是 chain
        host.cmd(
            f"nft add chain ip6 {table_name} {chain_name} "
            f'{{ type filter hook {chain_name} priority 0\\; }}'
        )

        print(f"✅ 建立 nftables table '{table_name}' 與 chain '{chain_name}' on {host.name}")

        host.cmd(f"setsid python3 {file_folder}/modify_server_port.py > /dev/null 2>&1 &")

def clear_nftable(net):

    for host in net.hosts:
        host.cmd(f"nft delete table ip6 myfilter")

def clear_bpf(net):
    for host in net.hosts:
        host.cmd(f"sudo tc qdisc del dev {host.defaultIntf()} clsact")

def del_log_file():
    log_dir = "./pcap"

# 建立 log 目錄（如果還沒存在）
    os.makedirs(log_dir, exist_ok=True)

    # 清空 log 目錄中的所有檔案
    for filename in os.listdir(log_dir):
        file_path = os.path.join(log_dir, filename)
        try:
            if os.path.isfile(file_path) or os.path.islink(file_path):
                os.unlink(file_path)  # 刪除檔案或連結
            elif os.path.isdir(file_path):
                import shutil
                shutil.rmtree(file_path)  # 若是子資料夾則整個刪除
        except Exception as e:
            print(f"❌ 無法刪除 {file_path}: {e}")




# def attach_phys_ports(net, topology_data):
#     """
#     Attach real NICs to OVS switches after net.start()
#     topology_data["phys_ports"] example:
#       [{"switch":"s3","iface":"enp1s0f0"}, {"switch":"s4","iface":"enp1s0f1"}]
#     """
#     phys_ports = topology_data.get("phys_ports", [])
#     if not phys_ports:
#         return

#     for p in phys_ports:
#         sw_name = p["switch"]
#         iface = p["iface"]

#         if sw_name not in net:
#             print(f"❌ phys_ports: switch {sw_name} not found in net")
#             continue

#         # 安全起見：先把介面抽乾淨（避免有 IP / 路由 / 被 NM 管）
#         # ⚠️ 不要用到你正在遠端連線的那張 NIC
#         os.system(f"sudo ip link set {iface} down")
#         os.system(f"sudo ip addr flush dev {iface}")
#         os.system(f"sudo ip link set {iface} up")

#         sw = net[sw_name]
#         print(f"✅ Attach physical iface {iface} -> {sw_name}")
#         Intf(iface, node=sw)

#         # optional: 關掉 offload，避免一些統計/行為怪異（可先留著）
#         os.system(f"sudo ethtool -K {iface} tso off gso off gro off lro off 2>/dev/null")


def sh(cmd: str) -> str:
    """Run shell command and return stdout (raise on error)."""
    return subprocess.check_output(cmd, shell=True, text=True, stderr=subprocess.STDOUT)

def attach_phys_ports_by_ovs(net, topology_data):
    """
    topology_data["phys_ports"] example:
      [{"switch":"s1","iface":"enp1s0f0"}, {"switch":"s2","iface":"enp1s0f1"}]
    """
    phys_ports = topology_data.get("phys_ports", [])
    if not phys_ports:
        print("No phys_ports in topology_data; skip attaching physical NICs.")
        return

    for p in phys_ports:
        sw_name = p["switch"]
        iface = p["iface"]

        if sw_name not in net:
            print(f"❌ phys_ports: switch {sw_name} not found in Mininet net")
            continue

        # Mininet 的 OVS bridge 名通常就是 switch 名（s1/s2/..）
        bridge = sw_name

        try:
            # 0) 確認介面存在
            sh(f"ip link show {iface} >/dev/null 2>&1 && echo OK")
        except Exception as e:
            print(f"❌ iface {iface} not found. Error: {e}")
            continue

        try:
            # 1) 抽乾淨：避免有 IP/route 干擾（你手動成功通常也要這步）
            print(f"[*] Prepare iface {iface}")
            sh(f"sudo ip link set {iface} down || true")
            sh(f"sudo ip addr flush dev {iface} || true")
            sh(f"sudo ip link set {iface} up || true")

            # 2) 如果已經在某個 OVS bridge 上，先移除（避免重複 add-port 報錯）
            # ovs-vsctl port-to-br <port> 會回傳它所在的 bridge，沒有就報錯
            try:
                old_br = sh(f"sudo ovs-vsctl port-to-br {iface}").strip()
                if old_br:
                    print(f"[*] {iface} is already on bridge {old_br}, removing first")
                    sh(f"sudo ovs-vsctl --if-exists del-port {old_br} {iface}")
            except Exception:
                pass  # not attached to any bridge

            # 3) 加到指定 bridge
            print(f"[+] ovs-vsctl add-port {bridge} {iface}")
            sh(f"sudo ovs-vsctl add-port {bridge} {iface}")

            # 4) optional：關 offload（有時候不關會讓一些統計/行為怪）
            sh(f"sudo ethtool -K {iface} tso off gso off gro off lro off 2>/dev/null || true")

            # 5) 驗證
            ports = sh(f"sudo ovs-vsctl list-ports {bridge}").split()
            if iface in ports:
                print(f"✅ Attached {iface} to {bridge}")
            else:
                print(f"❌ Attach seems failed: {iface} not in list-ports {bridge}")
                print(sh(f"sudo ovs-vsctl show"))

        except subprocess.CalledProcessError as e:
            print(f"❌ Failed attaching {iface} to {bridge}")
            print("Command output:\n", e.output)


def run_mininet(topology_name):
    """ 啟動 Mininet 並讀取指定的拓撲 """
    setLogLevel('info')

    # **修正 JSON 路徑**
    json_path = os.path.expanduser(f"{file_folder}/topology.json")

    # 讀取 JSON 檔案
    with open(json_path, 'r') as f:
        topology_config = json.load(f)
    
    if topology_name not in topology_config["topologies"]:
        print(f"❌ 找不到拓撲 `{topology_name}`，請檢查 JSON 檔案")
        return

    topology_data = topology_config["topologies"][topology_name]
    print(f"✅ 正在載入拓撲: {topology_data['name']}")

    topo = TopologyMaker(topology_data)
    net = Mininet(topo=topo, controller=RemoteController, switch=OVSSwitch, link=TCLink)



    # for node_conf in topology_data['nodes']:
    #     if 'physical_intf' in node_conf:
    #         p_intf = node_conf['physical_intf']  # 例如 "eth1"
    #         node_name = node_conf['name']        # 例如 "s3"
            
    #         print(f"🔗 Attaching physical interface {p_intf} to node {node_name}")
            
    #         # 取得 Mininet 中的節點物件
    #         mn_node = net.get(node_name)
            
    #         # 使用 Intf 將實體網卡掛載到該節點
    #         # 對於 Switch (OVSSwitch)，這會將實體網卡加入 OVS Bridge
    #         Intf(p_intf, node=mn_node)



    ssh = sshd()
    root = ssh.buildRootNode(net, switch=net['s1'], ip='2001:db8::100/64')
    net.start()

    # ✅ 把實體 NIC 掛到指定 switch（必須在 net.start() 後）
    #attach_phys_ports(net, topology_data)
    attach_phys_ports_by_ovs(net, topology_data)



    ssh.addRuleRootNode(root, routes = ['2001:db8::/64'])

    # 設定 IPv6 地址
    for host in net.hosts:
        if host.name in topo.host_ipv6:
            ipv6 = topo.host_ipv6[host.name]
            host.cmd(f'ip -6 addr add {ipv6}/64 dev {host.defaultIntf()}')
            print(f"Set IPv6 {ipv6} on {host.name}")
    
    ssh.startSSHService(net, root_pw='root')

    # 啟動 NetFilterQueue 來更新封包的 flow label
    start_netfilterqueue(net)
    # start_bpf(net)
    # create_nftable(net)

    # 顯示主機 MAC & IPv6
    for host in net.hosts:
        print(f"{host.name}: {host.MAC()} - {host.cmd('ip -6 addr show dev ' + str(host.defaultIntf()))}")

    CLI(net)  # 進入 Mininet CLI

    clear_netfilterqueue(net)
    # clear_nftable(net)
    # clear_bpf(net)

    net.stop()

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description="Run Mininet with Custom IPv6 Topologies")
    parser.add_argument(
        "topology",
        nargs="?",
        type=str,
        default="mesh_v2_topology", 
        help="Specify the topology name (e.g., mesh_topology, star_topology, ring_topology)")
    args = parser.parse_args()

    run_mininet(args.topology)

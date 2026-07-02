'''
主要的 Controller 操作，繼承於 topo_find.py 的基本 Controller
負責 
    1. 額外功能的對 Switch 指令操作，如 Multicast(Selection Method) 方式 
    2. Multicast & Unicast 對 Switch 的指令操作
    3. 將 commodity 存入 Multigroup Database 中
    4. 要求 ssh 傳送封包操作
    5. 與 App 做連接，透過 wsgi 
    6. 與 ssh server 做連接: ssh server port: 4888，連接 ssh server 透過 self.sshd 
'''
import os, sys, json, time
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))

from ryu.lib.packet import ethernet, ether_types
from ryu.app.wsgi import WSGIApplication

from ryu_controller.topo_find import TopoFind
from ryu_controller.tools.utils import print_dict, append_to_json, initialize_file
from ryu_controller.topo_rest_controller import TopologyRestController
from ryu_controller.data_structure.multiGroup_db import MultiGroupDB as MG_DB
from ryu_controller.tools.commodity_parser import commodity_parser as cm_parser
from ryu_controller.ssh_api_client import SSHManagerAPIWrapper
from ryu_controller.algorithm.greedy import myAlgorithm
import ryu_controller.tools.selection_method_parser as sm_parser
from ryu.ofproto import nicira_ext
import subprocess
from ryu.controller.handler import set_ev_cls
from ryu.controller import ofp_event
from ryu.controller.handler import MAIN_DISPATCHER
import binascii

from typing import List, Dict, Tuple, Set
import concurrent.futures
import time
import threading
from copy import deepcopy
import math

from ryu.lib import hub

class MyController(TopoFind):

    _CONTEXTS = {'wsgi': WSGIApplication}

    def __init__(self, *args, **kwargs):
        super(MyController, self).__init__(*args, **kwargs)
        print("My Controller Initialize")
        self.group_id_counter = 1
        self.priority = 100
        self.group_db = MG_DB()
        self.sshd_URL = "http://localhost:4888"
        self.sshd = SSHManagerAPIWrapper(port=4888)
        self.start_wsgi(**kwargs)

        # ===== 新增 =====
        self.link_to_trees = {}         # (u,v) -> [(commodity_name, tree_idx), ...]. 當某一條 link 壅塞時，快速找出「哪些 commodity 的哪些 tree 經過這條 link」。
        self.group_runtime = {}         # (node, inport, commodity_name) -> group metadata.記住 controller 當初在某個 switch 某個 inport 上，為某個 commodity 建了哪個 group，以及那個 group 的細節。
        self.commodity_runtime = {}     # commodity_name -> runtime info.記住每個 commodity 目前的整體執行狀態，例如目前的 tree 權重、原始權重、src、dst、group ip、port 等。
        
        self.reroute_lock = threading.Lock()
        self.reroute_in_progress = False
        self.reroute_timer = None
        self.latest_reroute_snapshot_paths = None
        self.latest_reroute_result = {
            "status": "idle",
            "timestamp": None,
            "reason": None,
            "failed_link": None,
            "commodities": [],
            "algorithm_result": [],
            "message": ""
        }
        self.original_demand_map = {}
        self.mouse_flow_estimate = {
            # 範例：
            # ("4", "5"): 5.0,
            # ("5", "4"): 5.0,
        }

        self.runtime_maintenance_thread = hub.spawn(self._runtime_maintenance_loop)

        # self.eval_mode = "ecmp"  
        # self.eval_mode = "mine"
        self.eval_mode = "edst"  
        

    FLOW_LABEL_TREE_RANGES = {
        0: (0x81000, 0x81FFF),
        1: (0x82000, 0x82FFF),
        2: (0x83000, 0x83FFF),
        3: (0x84000, 0x84FFF),
        4: (0x85000, 0x85FFF),
        5: (0x86000, 0x86FFF),
        6: (0x87000, 0x87FFF),
        7: (0x88000, 0x88FFF),
        8: (0x89000, 0x89FFF),
        9: (0x8A000, 0x8AFFF),
        10: (0x8B000, 0x8BFFF),
        11: (0x8C000, 0x8CFFF),
        12: (0x8D000, 0x8DFFF),
        13: (0x8E000, 0x8EFFF),
        14: (0x8F000, 0x8FFFF),
    }
    FLOW_LABEL_TREE_MASK = 0xFF000

    def _get_tree_prefix20(self, tree_idx: int) -> int:
        start, _ = self.FLOW_LABEL_TREE_RANGES[tree_idx]
        return start & 0xFF000



    def _build_set_tree_prefix_action(self, parser, t_idx):
        prefix20 = self._get_tree_prefix20(t_idx)   # 例如 0x81000
        mask = self.FLOW_LABEL_TREE_MASK            # 0xFF000，只改高 8 bits

        DEBUG_DIR = "simulation_result/debug"
        os.makedirs(DEBUG_DIR, exist_ok=True)
        flabel_PATH = os.path.join(DEBUG_DIR, "flabel.txt")

        act = parser.OFPActionSetField(
            ipv6_flabel=(prefix20, mask)
        )

        self.logger.info(
            f"[SET_FIELD TEST] tree={t_idx} prefix20=0x{prefix20:05x} mask=0x{mask:05x} act={act}"
        )

        with open(flabel_PATH, "a", encoding="utf-8") as f:
            f.write(
                f"[SET_FIELD TEST] tree={t_idx} prefix20=0x{prefix20:05x} "
                f"mask=0x{mask:05x} act={act}\n"
            )

        return act



    
    @set_ev_cls(ofp_event.EventOFPErrorMsg, MAIN_DISPATCHER)
    def error_msg_handler(self, ev):
        msg = ev.msg
        self.logger.error('OFPErrorMsg received: type=0x%02x code=0x%02x message=%s',
                        msg.type, msg.code, msg.data.hex())
        DEBUG_DIR = "simulation_result/debug"
        os.makedirs(DEBUG_DIR, exist_ok=True)
        OVS_ERROR_PATH= os.path.join(DEBUG_DIR, "OVS_ERROR.txt")
        with open(OVS_ERROR_PATH, "a", encoding="utf-8") as f:
            f.write(f"OFPErrorMsg received: type=0x{msg.type:02x} code=0x{msg.code:02x} message={msg.data}\n")


    
    def _runtime_maintenance_loop(self):
        while True:
            try:
                self.decay_link_status_if_idle(idle_sec=60)
            except Exception as e:
                self.logger.warning(f"[maintenance] decay_link_status_if_idle failed: {e}")

            hub.sleep(60)

    def setting_unicast_ip_to_host(self, name_list):
        """
        ECMP unicast baseline:
        只確保 src/dst 都有 ssh 連線資訊。
        不設定 multicast group IP，也不加 multicast route。
        """
        self.logger.info("[ECMP] setting unicast hosts")

        for name in name_list:
            src = self.group_db.get_src(name)
            dsts = self.group_db.get_dsts(name)

            if src:
                self.set_ssh_connect_way(src)

            for dst in dsts:
                self.set_ssh_connect_way(dst)

    def _ecmp_edge_to_tuple(self, edge):
        if isinstance(edge, tuple):
            return str(edge[0]), str(edge[1])
        u, v = str(edge).split("-", 1)
        return u, v


    def _ecmp_path_dict_to_node_list(self, path_dict):
        """
        {"h3-2": 17, "2-5": 17, "5-4": 17, "4-h8": 17}
        -> ["h3", "2", "5", "4", "h8"]

        注意：這假設 path_dict 保持插入順序。
        gui_tools.py 裡 _path_to_edge_bw_dict() 會保持順序。
        """
        edges = [self._ecmp_edge_to_tuple(e) for e in path_dict.keys()]
        if not edges:
            return []

        nodes = [edges[0][0]]
        for u, v in edges:
            if nodes[-1] != u:
                raise ValueError(f"[ECMP] path order not continuous: {edges}")
            nodes.append(v)

        return nodes
    
    def apply_ecmp_instruction_to_switch(self, name_list):
        """
        ECMP unicast baseline:
        每個 commodity 都是 src -> single dst。
        在 ingress switch 裝 SELECT group，bucket 為所有 shortest paths 的下一跳。
        在中間 switch 裝 deterministic ipv6_src/ipv6_dst forwarding rule。
        """
        self.logger.info(f"[ECMP] install ECMP rules for {name_list}")

        for name in name_list:
            src = self.group_db.get_src(name)
            dsts = self.group_db.get_dsts(name)

            if not dsts:
                self.logger.warning(f"[ECMP] {name} has no dst")
                continue

            dst = dsts[0]

            src_ip = self.topo.get_host_single_ipv6(src)
            dst_ip = self.topo.get_host_single_ipv6(dst)

            if src_ip is None or dst_ip is None:
                self.logger.warning(f"[ECMP] missing ip: src={src}:{src_ip}, dst={dst}:{dst_ip}")
                continue

            paths = self.group_db.get_paths(name)
            if not paths:
                self.logger.warning(f"[ECMP] no paths for {name}")
                continue

            node_paths = []
            for p in paths:
                try:
                    node_paths.append(self._ecmp_path_dict_to_node_list(p))
                except Exception as e:
                    self.logger.warning(f"[ECMP] parse path failed for {name}: {p}, err={e}")

            if not node_paths:
                continue

            # path 格式: [src_host, ingress_sw, ..., dst_host]
            ingress_sw = node_paths[0][1]
            ingress_dp = self.topo.get_datapath(ingress_sw)
            parser = ingress_dp.ofproto_parser

            # source host -> ingress switch 的 in_port
            _, ingress_inport = self.topo.get_link(src, ingress_sw)

            # ingress SELECT group buckets
            out_ports = []

            for path in node_paths:
                if len(path) < 3:
                    continue

                next_node = path[2]
                out_port, _ = self.topo.get_link(ingress_sw, next_node)

                if out_port not in out_ports:
                    out_ports.append(out_port)

            group_id = self.group_id_counter
            self.group_id_counter += 1

            self.send_group_ecmp_method(
                ingress_dp,
                out_ports,
                group_id
            )

            # ingress flow: src -> dst 進來後丟給 SELECT group
            match = parser.OFPMatch(
                in_port=ingress_inport,
                eth_type=ether_types.ETH_TYPE_IPV6,
                ipv6_src=src_ip,
                ipv6_dst=dst_ip
            )
            actions = [parser.OFPActionGroup(group_id)]
            self.add_flow(ingress_dp, self.priority, match, actions)

            # 每條 path 的後續節點安裝 deterministic forwarding
            for path in node_paths:
                # i=2 開始，因為 i=1 是 ingress_sw，已經由 SELECT group 處理
                for i in range(2, len(path) - 1):
                    sw = path[i]
                    prev_node = path[i - 1]
                    next_node = path[i + 1]

                    if str(sw).startswith("h"):
                        continue

                    dp = self.topo.get_datapath(sw)
                    parser = dp.ofproto_parser

                    _, in_port = self.topo.get_link(prev_node, sw)
                    out_port, _ = self.topo.get_link(sw, next_node)

                    match = parser.OFPMatch(
                        in_port=in_port,
                        eth_type=ether_types.ETH_TYPE_IPV6,
                        ipv6_src=src_ip,
                        ipv6_dst=dst_ip
                    )
                    actions = [parser.OFPActionOutput(out_port)]
                    self.add_flow(dp, self.priority, match, actions)

            self.logger.info(f"[ECMP] installed {name}: {src}->{dst}, paths={node_paths}")

    def ask_host_to_send_ecmp_unicast_iperf(self, commodities_name_list):
        self.logger.info(f"[ECMP] start unicast iperf for {commodities_name_list}")

        duration = 200
        base_port = 7000
        log_dir = "simulation_result/raw_data/ECMP"
        abs_log_dir = f"/home/canlab/mpmc/{log_dir}"

        # 1. Start servers only log
        for idx, name in enumerate(commodities_name_list):
            dsts = self.group_db.get_dsts(name)
            self.logger.info(f"[ECMP] name={name}, dsts={dsts}")

            if not dsts:
                self.logger.warning(f"[ECMP] skip {name}, empty dsts")
                continue

            dst = dsts[0]
            dst_ip = self.topo.get_host_single_ipv6(dst)
            port = base_port + idx

            self.logger.info(f"[ECMP] prepare server name={name}, dst={dst}, dst_ip={dst_ip}, port={port}")

            self.set_ssh_connect_way(dst)

            server_log = f"{abs_log_dir}/iperf_unicast_server_{name}_{dst}_p{port}.log"

            cmd = (
                f"test -d {abs_log_dir} || echo 'LOG_DIR_NOT_FOUND: {abs_log_dir}'; "
                f"touch {server_log}; "
                f"echo '[ECMP SERVER START] name={name} dst={dst} ip={dst_ip} port={port}' >> {server_log}; "
                # f"pkill -f 'iperf -s.*-p {port}' || true; "
                f"setsid timeout {duration + 5} "
                f"iperf -s -u -e -V -B {dst_ip} -p {port} -i 1 "
                f">> {server_log} 2>&1 & "
                f"echo SERVER_LOG={server_log}"
            )

            out = self.sshd.execute_command(dst, cmd)
            self.logger.info(f"[ECMP] server command on {dst}, out={out}")

        time.sleep(1)

        # 2. Start clients, no client log
        for idx, name in enumerate(commodities_name_list):
            src = self.group_db.get_src(name)
            dsts = self.group_db.get_dsts(name)

            if not dsts:
                self.logger.warning(f"[ECMP] skip client {name}, empty dsts")
                continue

            dst = dsts[0]
            dst_ip = self.topo.get_host_single_ipv6(dst)
            bw = self.group_db.get_total_bandwidth(name)
            port = base_port + idx

            self.logger.info(f"[ECMP] prepare client name={name}, src={src}, dst={dst}, dst_ip={dst_ip}, bw={bw}, port={port}")

            self.set_ssh_connect_way(src)

            client_log = f"{abs_log_dir}/iperf_unicast_client_{name}_{src}_to_{dst}_p{port}.log"

            cmd = (
                f"setsid "
                f"iperf -V -c {dst_ip} -u -e "
                f"-b {bw}M -t {duration} -p {port} -i 1 "
                f"> {client_log} 2>&1 & "
                f"echo CLIENT_LOG={client_log}"
            )

            out = self.sshd.execute_command(src, cmd)
            self.logger.info(f"[ECMP] client command on {src}, out={out}")
            with open("simulation_result/debug/ecmp_iperf_cmd.txt", "a", encoding="utf-8") as f:
                f.write(f"[CLIENT] name={name}, bw={bw}, cmd={cmd}\n")
        
    def decay_penalty_after_reroute(self, failed_link=None, idle_sec=60):
        now = time.time()

        DEBUG_DIR = "simulation_result/debug"
        os.makedirs(DEBUG_DIR, exist_ok=True)
        penalty_decay_PATH = os.path.join(DEBUG_DIR, "penalty_decay.txt")

        for (u, v), st in self.topo.link_state.items():
            if not self._is_switch_switch_link((u, v)):
                continue

            if failed_link is not None and (u, v) == tuple(failed_link):
                continue

            if st.get("reroute_needed", False):
                continue

            penalty = st.get("penalty_level", 0)
            if penalty <= 0:
                continue

            last_pause = st.get("last_pause_ts", 0)
            if last_pause > 0 and (now - last_pause) < idle_sec:
                continue

            old_penalty = penalty
            st["penalty_level"] = max(0, penalty - 1)

            with open(penalty_decay_PATH, "a", encoding="utf-8") as f:
                f.write(
                    f"[penalty-decay] link={(u,v)} "
                    f"{old_penalty} -> {st['penalty_level']}, "
                    f"failed_link={failed_link}, "
                    f"last_pause={last_pause}, now={now}\n"
                )
    
    def decay_link_status_if_idle(self, idle_sec=60):
        now = time.time()

        DEBUG_DIR = "simulation_result/debug"
        os.makedirs(DEBUG_DIR, exist_ok=True)
        decay_PATH = os.path.join(DEBUG_DIR, "link_decay.txt")
        penalty_decay_PATH = os.path.join(DEBUG_DIR, "penalty_decay.txt")

        def downgrade(status):
            if status == "critical":
                return "hot"
            elif status == "hot":
                return "warn"
            elif status == "warn":
                return "normal"
            return "normal"

        for (u, v), st in self.topo.link_state.items():
            if not self._is_switch_switch_link((u, v)):
                continue

            last_pause = st.get("last_pause_ts", 0)
            old_status = st.get("status", "normal")
            old_penalty = st.get("penalty_level", 0)

            # if last_pause <= 0:
            #     continue

            # if now - last_pause < idle_sec:
            #     continue

            # # 先做 status decay
            # new_status = downgrade(old_status)
            # if new_status != old_status:
            #     st["status"] = new_status

            # 如果有 pause 紀錄，才做 status decay
            if last_pause > 0 and (now - last_pause) >= idle_sec:
                new_status = downgrade(old_status)
                if new_status != old_status:
                    st["status"] = new_status

                with open(decay_PATH, "a", encoding="utf-8") as f:
                    f.write(
                        f"[status-decay] link={(u,v)} "
                        f"{old_status} -> {new_status}, "
                        f"last_pause={last_pause}, now={now}\n"
                    )

            # 再做 penalty decay：只有 normal 才能減
            # if st.get("status", "normal") == "normal" and old_penalty > 0:
            #     st["penalty_level"] = max(0, old_penalty - 1)

                with open(penalty_decay_PATH, "a", encoding="utf-8") as f:
                    f.write(
                        f"[penalty-decay] link={(u,v)} "
                        f"{old_penalty} -> {st['penalty_level']}, "
                        f"status={st.get('status')}, "
                        f"last_pause={last_pause}, now={now}\n"
                    )
    
    
    def get_mouse_flow_estimate_for_link(self, failed_link):
        """
        用目前 link runtime state 估計這條 link 上的 mouse flow 大小。
        最簡單版本：
            estimated_mouse = raw_capacity - safe_capacity + 1

        例如:
            raw=20, safe=16  -> 5
            raw=20, safe=15  -> 6
        """
        if not failed_link or len(failed_link) != 2:
            return 0.0

        st = self.topo.get_link_runtime_state(*failed_link)
        if st is None:
            return 0.0

        raw_cap = st.get("raw_capacity")
        safe_cap = st.get("safe_capacity")

        if raw_cap is None or safe_cap is None:
            return 0.0

        est = float(raw_cap) - float(safe_cap) + 1.0
        return max(0.0, est)
        
    
    def compute_commodity_served(self, commodity):
        # """
        # 對單一 commodity 計算目前實際可滿足的 demand。
        # 假設每棵 tree 的每條 edge flow 值一致，取任一條 edge 的值即可。
        # """
        paths = commodity.get("paths", [])
        served = 0.0

        for tree in paths:
            if not tree:
                continue
            try:
                flow = float(next(iter(tree.values())))
                served += flow
            except Exception:
                continue

        return served

    def compute_static_score(self, packet):
        total_served = 0.0
        per_commodity = {}

        for commodity in packet:
            name = commodity.get("name")
            served = self.compute_commodity_served(commodity)
            per_commodity[name] = served
            total_served += served

        return total_served, per_commodity

    def should_accept_reroute_by_static_score(
        self,
        old_packet,
        new_packet,
        failed_link=None
    ):
        # """
        # 新版第一階段判定：
        # - old_total 用 reroute 前目前 DB 匯出的 total_served
        # - 但要扣掉該 failed_link 上預估的 mouse flow
        # - new_total 用 reroute 新算出來的 total_served
        # - 直接比較：
        #     new_total >= adjusted_old_total  => 接受
        #     new_total <  adjusted_old_total  => 不接受
        # """

        old_total, old_per = self.compute_static_score(old_packet)
        new_total, new_per = self.compute_static_score(new_packet)

        estimated_mouse_load = self.get_mouse_flow_estimate_for_link(failed_link)
        adjusted_old_total = max(0.0, old_total - estimated_mouse_load)

        reason = {
            "accepted": True,
            "old_total_served": old_total,
            "estimated_mouse_load": estimated_mouse_load,
            "adjusted_old_total": adjusted_old_total,
            "new_total_served": new_total,
            "old_per_commodity": old_per,
            "new_per_commodity": new_per,
            "failed_reason": None,
            "failed_commodity": None,
            "failed_link": list(failed_link) if failed_link is not None else None,
        }

        if new_total < adjusted_old_total:
            reason["accepted"] = False
            reason["failed_reason"] = (
                f"new_total_served={new_total} < adjusted_old_total={adjusted_old_total}"
            )
            return False, reason

        return True, reason
    
    def export_current_packet_from_db(self):
        # """
        # 從目前 group_db 匯出一份 packet-like 結構，
        # 格式盡量和 _run_reroute_algorithm() 回傳的 packet 一致，
        # 供 static score 比較使用。
        # """
        packet = []

        for commodity_name in self.group_db.commodities.keys():
            info = self.group_db.get_commodity_info(commodity_name)
            com = self.group_db.get_commodity(commodity_name)
            if not info or com is None:
                continue

            try:
                total_demand = com.get_total_bandwidth()
            except Exception:
                total_demand = info.get("total_demand", info.get("bw", 0))

            paths_list = []
            try:
                for g in com.get_group_list():
                    p = {f"{u}-{v}": bw for (u, v), bw in g.get_path().items()}
                    paths_list.append(p)
            except Exception:
                paths_list = []

            packet.append({
                "name": commodity_name,
                "source": com.get_src() if hasattr(com, "get_src") else info.get("src"),
                "destinations": com.get_dsts() if hasattr(com, "get_dsts") else info.get("dsts", []),
                "total_demand": total_demand,
                "paths": paths_list,
            })

        return packet
    
    
    
    def capture_original_demands_if_needed(self):
        if self.original_demand_map:
            return

        for commodity_name in self.group_db.commodities.keys():
            info = self.group_db.get_commodity_info(commodity_name)
            com = self.group_db.get_commodity(commodity_name)

            if not info or com is None:
                continue

            try:
                total_demand = com.get_total_bandwidth()
            except Exception:
                bw_list = info.get("bw", [])
                total_demand = sum(bw_list) if isinstance(bw_list, list) else bw_list

            self.original_demand_map[commodity_name] = total_demand

        self.logger.info(f"[reroute] captured original_demand_map={self.original_demand_map}")
    
    def stop_iperf_for_commodities(self, commodity_names):
        # """
        # 停止這批 commodity 相關 host 上的 iperf 與 timeout 程序
        # """
        hosts = set()

        for name in commodity_names:
            if name not in self.group_db.commodities:
                continue
            src = self.group_db.get_src(name)
            dsts = self.group_db.get_dsts(name)
            if src:
                hosts.add(src)
            for d in dsts:
                hosts.add(d)

        stop_cmd = (
            "pkill -f 'iperf -c' ; "
            "pkill -f 'iperf -s' ; "
            "pkill -f 'timeout .*iperf' ; "
            "true"
        )

        for host in sorted(hosts):
            try:
                self.set_ssh_connect_way(host)
                out = self.sshd.execute_command(host, stop_cmd)
                self.logger.info(f"[reroute] stop iperf on {host}: {out}")
            except Exception as e:
                self.logger.warning(f"[reroute] failed to stop iperf on {host}: {e}")
    

    def reset_runtime_but_keep_penalty(self):
        # 1. 清 controller runtime
        self.link_to_trees.clear()
        self.group_runtime.clear()
        self.commodity_runtime.clear()
        self.group_db = MG_DB()
        self.group_id_counter = 1

        # 2. link_state 只保留 penalty_level 與基本 capacity
        for (u, v), st in self.topo.link_state.items():
            if not self._is_switch_switch_link((u, v)):
                continue

            raw_cap = st.get("raw_capacity")
            upper = st.get("upper_ratio", 0.8)
            # lower = st.get("lower_ratio", 0.4)
            penalty = st.get("penalty_level", 0)

            if raw_cap is None:
                continue

            # 你可以調整這個 penalty 對 capacity 的影響
            safe_cap = max(1.0, float(raw_cap) * float(upper) - float(penalty))
            if penalty <= 1:
                slack = int(round(raw_cap * (1 - upper) - penalty)) if raw_cap is not None else None
            elif penalty > 1:
                slack = 0


            st["upper_ratio"] = upper
            # st["lower_ratio"] = lower
            st["safe_capacity"] = int(round(safe_cap))
            st["slack_capacity"] = slack
            st["borrowed_load"] = 0.0
            st["last_pause_ts"] = 0
            st["last_rebalance_ts"] = 0
            st["reroute_needed"] = False
            st["status"] = "normal"
            # st["penalty_level"] 保留不動

    def clear_switch_rules_for_reroute(self):
        for node, dp in self.topo.datapath.items():
            try:
                parser = dp.ofproto_parser
                ofproto = dp.ofproto

                # 1. 刪一般 flow
                match = parser.OFPMatch()
                # flow_mod = parser.OFPFlowMod(
                #     datapath=dp,
                #     table_id=0,
                #     command=ofproto.OFPFC_DELETE,
                #     out_port=ofproto.OFPP_ANY,
                #     out_group=ofproto.OFPG_ANY,
                #     match=match
                # )
                flow_mod = parser.OFPFlowMod(
                    datapath=dp,
                    table_id=0,
                    command=ofproto.OFPFC_DELETE,
                    out_port=ofproto.OFPP_ANY,
                    out_group=ofproto.OFPG_ANY,
                    match=parser.OFPMatch(),
                    cookie=0x1000,
                    cookie_mask=0xffffffffffffffff
                )
                dp.send_msg(flow_mod)

                # 2. 刪所有 group
                group_mod = parser.OFPGroupMod(
                    dp,
                    ofproto.OFPGC_DELETE,
                    ofproto.OFPGT_ALL,
                    ofproto.OFPG_ALL
                )
                dp.send_msg(group_mod)

                # 3. 補回 table-miss / pause-frame rule
                self._install_base_rules_after_clear(dp)

            except Exception as e:
                self.logger.warning(f"[reroute] clear rules failed on switch {node}: {e}")

    def _install_base_rules_after_clear(self, datapath):
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        pause_match = parser.OFPMatch(
            eth_dst="01:80:c2:00:00:01",
            eth_type=0x8808
        )
        pause_actions = [
            parser.OFPActionOutput(ofproto.OFPP_CONTROLLER, ofproto.OFPCML_NO_BUFFER)
        ]
        self.add_flow(datapath, 100, pause_match, pause_actions)

        match = parser.OFPMatch()
        actions = [parser.OFPActionOutput(ofproto.OFPP_CONTROLLER,
                                        ofproto.OFPCML_NO_BUFFER)]
        self.add_flow(datapath, 0, match, actions)

    
    def _run_reroute_algorithm(self, reroute_input):
        
        DEBUG_DIR = "simulation_result/debug"
        os.makedirs(DEBUG_DIR, exist_ok=True)
        packet_PATH= os.path.join(DEBUG_DIR, "packet.txt")

        
        nodes = reroute_input["nodes"]
        capacities = reroute_input["capacities"]
        commodities = reroute_input["commodities"]

        algo = myAlgorithm(nodes, capacities, commodities)
        result = algo.run(3, 3)   # 先沿用你原本設定

        parser = cm_parser()
        packet = []

        for com in commodities:
            commodity = parser.serialize_commodity(
                name=com["name"],
                src=com["source"],
                dsts=com["destinations"],
                demand=com["demand"],
                paths=result.get(com["name"], [])
            )
            packet = parser.add_packet(commodity, packet)

        with open(packet_PATH, "a", encoding="utf-8") as f:
            f.write(f"{packet}\n")
            f.write(f"{result}\n")

        return packet, result
    

    def execute_scheduled_reroute(self):
        with self.reroute_lock:
            if self.reroute_in_progress:
                self.logger.info("[reroute] skip because reroute already running")
                return

            self.reroute_in_progress = True
            snapshot_paths = deepcopy(self.latest_reroute_snapshot_paths)
            self.reroute_timer = None

        try:
            if not snapshot_paths:
                self.logger.warning("[reroute] no snapshot_paths found")
                return

            commodities_path = snapshot_paths.get("commodities_snapshot")
            link_state_path = snapshot_paths.get("link_state_snapshot")
            if not commodities_path or not link_state_path:
                self.logger.warning(f"[reroute] invalid snapshot_paths={snapshot_paths}")
                return

            # 讀 snapshot
            reroute_input = self._build_reroute_inputs_from_snapshots(
                commodities_path, link_state_path
            )
            commodity_names = [c["name"] for c in reroute_input["commodities"]]

            self.latest_reroute_result = {
                "status": "running",
                "timestamp": time.time(),
                "reason": reroute_input.get("reason"),
                "failed_link": reroute_input.get("failed_link"),
                "commodities": commodity_names,
                "algorithm_result": [],
                "message": "reroute is running"
            }

            # # 1) 停 iperf
            # self.stop_iperf_for_commodities(commodity_names)

            # # 2) 跑演算法
            # packet, raw_result = self._run_reroute_algorithm(reroute_input)

            # # 3) 清舊 switch / 舊 controller runtime
            # self.clear_switch_rules_for_reroute()
            # self.reset_runtime_but_keep_penalty()

            # # 4) 重建 DB
            # name_list = self.assign_commodities_to_db(packet)

            # # 5) 重設 host / switch
            # self.setting_commodity_ip_to_host(name_list)
            # self.apply_instruction_to_switch(name_list)

            # # 6) 重啟 iperf
            # self.ask_host_to_send_packet_by_one_iperf(name_list)

            # # 7) 更新 GUI 可取結果
            # self.latest_reroute_result = {
            #     "status": "done",
            #     "timestamp": time.time(),
            #     "reason": reroute_input.get("reason"),
            #     "failed_link": reroute_input.get("failed_link"),
            #     "commodities": name_list,
            #     "algorithm_result": packet,
            #     "message": "reroute finished"
            # }
            # 0) 先抓 reroute 前的舊 packet（還沒 reset 前抓）
            old_packet = self.export_current_packet_from_db()

            # 1) 停 iperf
            self.stop_iperf_for_commodities(commodity_names)

            # 2) 跑演算法
            packet, raw_result = self._run_reroute_algorithm(reroute_input)

            # 2.5) 先做第一階段靜態比較
            failed_link = reroute_input.get("failed_link")
            if failed_link is not None:
                failed_link = tuple(str(x) for x in failed_link)

            accept_static, static_reason = self.should_accept_reroute_by_static_score(
                old_packet=old_packet,
                new_packet=packet,
                failed_link=failed_link
            )

            DEBUG_DIR = "simulation_result/debug"
            os.makedirs(DEBUG_DIR, exist_ok=True)
            static_check_PATH = os.path.join(DEBUG_DIR, "reroute_static_check.txt")

            with open(static_check_PATH, "a", encoding="utf-8") as f:
                f.write("===== reroute static check =====\n")
                f.write(json.dumps(static_reason, ensure_ascii=False, indent=4))
                f.write("\n")

            if not accept_static:
                # 不接受 reroute，直接恢復原本 iperf，不清規則、不重建 DB
                self.latest_reroute_result = {
                    "status": "rejected_static",
                    "timestamp": time.time(),
                    "reason": reroute_input.get("reason"),
                    "failed_link": reroute_input.get("failed_link"),
                    "commodities": commodity_names,
                    "algorithm_result": packet,
                    "message": f"reroute rejected by static check: {static_reason.get('failed_reason')}",
                    "static_check": static_reason,
                }

                self.logger.info(
                    f"[reroute] rejected by static check: {static_reason.get('failed_reason')}"
                )

                # 因為前面已經 stop iperf 了，這裡要恢復原本傳送
                self.ask_host_to_send_packet_by_one_iperf(commodity_names)
                return

            # 3) 清舊 switch / 舊 controller runtime
            self.clear_switch_rules_for_reroute()
            self.reset_runtime_but_keep_penalty()

            # 4) 重建 DB
            name_list = self.assign_commodities_to_db(packet)

            # 5) 重設 host / switch
            self.setting_commodity_ip_to_host(name_list)
            self.apply_instruction_to_switch(name_list)

            #penalty 回退規則
            # self.decay_penalty_after_reroute(failed_link=failed_link, idle_sec=60)

            # 6) 重啟 iperf
            # time.sleep(30)
            # self.ask_host_to_send_packet_by_one_iperf(name_list)
            # 6) 重啟 iperf，反向啟動：commodity4 -> commodity1
            restart_name_list = list(reversed(name_list))
            self.ask_host_to_send_packet_by_one_iperf(restart_name_list)

            # 7) 更新 GUI 可取結果
            self.latest_reroute_result = {
                "status": "done",
                "timestamp": time.time(),
                "reason": reroute_input.get("reason"),
                "failed_link": reroute_input.get("failed_link"),
                "commodities": name_list,
                "algorithm_result": packet,
                "message": "reroute finished",
                "static_check": static_reason,
            }

            self.logger.info("[reroute] reroute finished successfully")

        except Exception as e:
            import traceback
            traceback.print_exc()

            self.latest_reroute_result = {
                "status": "failed",
                "timestamp": time.time(),
                "reason": "exception",
                "failed_link": None,
                "commodities": [],
                "algorithm_result": [],
                "message": str(e)
            }
            self.logger.error(f"[reroute] failed: {e}")

        finally:
            with self.reroute_lock:
                self.reroute_in_progress = False
    
    def _load_json(self, path):
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)

    def _build_reroute_inputs_from_snapshots(self, commodities_path, link_state_path):
        com_snap = self._load_json(commodities_path)
        link_snap = self._load_json(link_state_path)

        DEBUG_DIR = "simulation_result/debug"
        os.makedirs(DEBUG_DIR, exist_ok=True)
        build_reroute_PATH = os.path.join(DEBUG_DIR, "build_reroute.txt")

        commodities_dict = com_snap.get("commodities", {})
        link_state_dict = link_snap.get("link_state", {})

        # 1) nodes: 直接用 topo 現況
        nodes = list(self.topo.get_nodes())

        # 2) 先用 topo 現況建立「完整圖」(包含 host-switch + switch-switch)
        capacities = {}

        for (u, v), bw in self.topo.link_bw.items():
            if bw is None:
                continue
            try:
                capacities[f"{u}-{v}"] = float(bw)
            except Exception:
                pass

        # 3) 再用 snapshot 覆蓋 switch-switch 邊容量
        #    這樣 reroute 只會改 switch-switch，host-switch 邊保留
        for link_str, st in link_state_dict.items():
            try:
                u, v = link_str.split("-", 1)
            except Exception:
                continue

            # safe_cap = st.get("safe_capacity")
            raw_cap = st.get("raw_capacity")
            penalty = st.get("penalty_level", 0)
            rate = st.get("upper_ratio", 0)


            # base = raw_cap if safe_cap is not None else raw_cap
            # if base is None:
            #     continue

            cap = max(1.0, float(raw_cap)*rate - float(penalty))
            capacities[f"{u}-{v}"] = int(cap)

        # 4) commodities 轉成 myAlgorithm 要的格式
        algo_commodities = []
        for name, info in commodities_dict.items():
            algo_commodities.append({
                "name": info["name"],
                "source": info["src"],
                "destinations": info.get("dsts", []),
                "demand": info.get("target_demand", info.get("demand", 0))
            })

        with open(build_reroute_PATH, "a", encoding="utf-8") as f:
            f.write("=== algo_commodities ===\n")
            f.write(f"{algo_commodities}\n")
            f.write("=== capacities sample ===\n")
            for k in sorted(capacities.keys()):
                f.write(f"{k}: {capacities[k]}\n")

        return {
            "nodes": nodes,
            "capacities": capacities,
            "commodities": algo_commodities,
            "failed_link": com_snap.get("failed_link"),
            "reason": com_snap.get("reason"),
            "raw_commodities_snapshot": com_snap,
            "raw_link_state_snapshot": link_snap
        }
    
    
    def schedule_reroute_from_snapshots(self, snapshot_paths, delay=5.0):
        # """
        # snapshot_paths = {
        #     "commodities_snapshot": "...json",
        #     "link_state_snapshot": "...json"
        # }
        # """
        with self.reroute_lock:
            self.latest_reroute_snapshot_paths = snapshot_paths

            # 若已有 timer，取消舊的，保留最新一次 snapshot
            if self.reroute_timer is not None:
                try:
                    self.reroute_timer.cancel()
                except Exception:
                    pass
                self.reroute_timer = None

            if self.reroute_in_progress:
                self.logger.info("[reroute] reroute already in progress, only refresh latest snapshot reference")
                return

            self.reroute_timer = threading.Timer(delay, self.execute_scheduled_reroute)
            self.reroute_timer.daemon = True
            self.reroute_timer.start()

            self.latest_reroute_result = {
                "status": "scheduled",
                "timestamp": time.time(),
                "reason": "reroute_scheduled",
                "failed_link": None,
                "commodities": [],
                "algorithm_result": [],
                "message": f"reroute scheduled after {delay} sec"
            }

            self.logger.info(f"[reroute] scheduled after {delay} sec, snapshot={snapshot_paths}")
    
    
    
    
    def _link_key_to_str(self, link_key):
        if not link_key or len(link_key) != 2:
            return str(link_key)
        return f"{link_key[0]}-{link_key[1]}"
    
    def _serialize_switch_link_state_only(self):
        result = {}

        for (u, v), st in self.topo.link_state.items():
            if not self._is_switch_switch_link((u, v)):
                continue

            key = self._link_key_to_str((u, v))
            result[key] = dict(st)

        return result
        # return self._get_symmetric_switch_link_state()
    
    def _status_rank(self, status):
        rank = {
            "normal": 0,
            "warn": 1,
            "hot": 2,
            "critical": 3
        }
        return rank.get(status, 0)
    
    def _get_symmetric_switch_link_state(self):
        # """
        # 回傳一份已對稱化的 switch-switch link runtime state。
        # key 仍保留雙向，例如:
        #     "2-5": {...}
        #     "5-2": {...}
        # 但兩邊內容會被同步成一致。
        # """
        result = {}
        processed = set()

        for (u, v), st_uv in self.topo.link_state.items():
            if not self._is_switch_switch_link((u, v)):
                continue

            if (u, v) in processed:
                continue

            rev = (v, u)
            st_vu = self.topo.link_state.get(rev)

            # 如果沒有反向邊，就直接保留原值
            if st_vu is None:
                key = self._link_key_to_str((u, v))
                result[key] = dict(st_uv)
                processed.add((u, v))
                continue

            # 兩邊都存在，做對稱化
            merged = {}

            merged["raw_capacity"] = st_uv.get("raw_capacity", st_vu.get("raw_capacity"))
            merged["upper_ratio"] = st_uv.get("upper_ratio", st_vu.get("upper_ratio"))
            # merged["lower_ratio"] = st_uv.get("lower_ratio", st_vu.get("lower_ratio"))

            safe_uv = st_uv.get("safe_capacity")
            safe_vu = st_vu.get("safe_capacity")
            if safe_uv is None:
                merged["safe_capacity"] = safe_vu
            elif safe_vu is None:
                merged["safe_capacity"] = safe_uv
            else:
                merged["safe_capacity"] = min(safe_uv, safe_vu)

            borrowed_uv = st_uv.get("borrowed_load", 0.0)
            borrowed_vu = st_vu.get("borrowed_load", 0.0)
            merged["borrowed_load"] = max(borrowed_uv, borrowed_vu)

            slack_uv = st_uv.get("slack_capacity")
            slack_vu = st_vu.get("slack_capacity")
            if slack_uv is None:
                merged["slack_capacity"] = slack_vu
            elif slack_vu is None:
                merged["slack_capacity"] = slack_uv
            else:
                merged["slack_capacity"] = min(slack_uv, slack_vu)

            merged["last_pause_ts"] = max(
                st_uv.get("last_pause_ts", 0),
                st_vu.get("last_pause_ts", 0)
            )
            merged["last_rebalance_ts"] = max(
                st_uv.get("last_rebalance_ts", 0),
                st_vu.get("last_rebalance_ts", 0)
            )

            merged["penalty_level"] = max(
                st_uv.get("penalty_level", 0),
                st_vu.get("penalty_level", 0)
            )

            merged["reroute_needed"] = (
                st_uv.get("reroute_needed", False) or
                st_vu.get("reroute_needed", False)
            )

            status_uv = st_uv.get("status", "normal")
            status_vu = st_vu.get("status", "normal")
            merged["status"] = status_uv if self._status_rank(status_uv) >= self._status_rank(status_vu) else status_vu

            key_uv = self._link_key_to_str((u, v))
            key_vu = self._link_key_to_str((v, u))

            result[key_uv] = dict(merged)
            result[key_vu] = dict(merged)

            processed.add((u, v))
            processed.add((v, u))

        return result
    def _serialize_all_commodities_minimal(self):
        result = {}

        for commodity_name in self.group_db.commodities.keys():
            info = self.group_db.get_commodity_info(commodity_name)
            if not info:
                continue

            bw_list = info.get("bw", [])
            served_demand = sum(bw_list) if isinstance(bw_list, list) else bw_list

            target_demand = info.get("target_demand", None)

            if target_demand is None:
                target_demand = self.original_demand_map.get(commodity_name, served_demand)

            result[commodity_name] = {
                "name": commodity_name,
                "src": info.get("src"),
                "dsts": info.get("dsts", []),
                "demand": target_demand,         # reroute 演算法真正用這個
                "target_demand": target_demand,  # 原始目標
                "served_demand": served_demand,  # reroute 前實際值
                "dst_ip": info.get("dst_ip"),
                "dport": info.get("dport")
            }

        return result
        
    # def _serialize_all_commodities_minimal(self):
    #     result = {}

    #     for commodity_name in self.group_db.commodities.keys():
    #         info = self.group_db.get_commodity_info(commodity_name)
    #         if not info:
    #             continue

    #         bw_list = info.get("bw", [])
    #         demand = sum(bw_list) if isinstance(bw_list, list) else bw_list

    #         result[commodity_name] = {
    #             "name": commodity_name,
    #             "src": info.get("src"),
    #             "dsts": info.get("dsts", []),
    #             "demand": demand,
    #             "dst_ip": info.get("dst_ip"),
    #             "dport": info.get("dport")
    #         }

    #     return result
    
    def save_commodities_snapshot(self, trigger_commodities, failed_link=None, reason="unknown", failed_targets=None):
        DEBUG_DIR = "simulation_result/debug"
        SNAPSHOT_DIR = os.path.join(DEBUG_DIR, "reroute_snapshots")
        os.makedirs(SNAPSHOT_DIR, exist_ok=True)

        ts = time.time()

        snapshot = {
            "snapshot_type": "commodities_snapshot",
            "timestamp": ts,
            "trigger_commodities": trigger_commodities,
            "failed_link": list(failed_link) if failed_link is not None else None,
            "reason": reason,
            "failed_targets": failed_targets if failed_targets is not None else [],
            "commodities": self._serialize_all_commodities_minimal()
        }

        filename = f"reroute_{int(ts)}_commodities.json"
        path = os.path.join(SNAPSHOT_DIR, filename)

        with open(path, "w", encoding="utf-8") as f:
            json.dump(snapshot, f, ensure_ascii=False, indent=4)

        self.logger.info(f"[snapshot] saved commodities snapshot: {path}")
        return path
    
    def save_link_state_snapshot(self, trigger_commodities, failed_link=None, reason="unknown", failed_targets=None):
        DEBUG_DIR = "simulation_result/debug"
        SNAPSHOT_DIR = os.path.join(DEBUG_DIR, "reroute_snapshots")
        os.makedirs(SNAPSHOT_DIR, exist_ok=True)

        ts = time.time()

        snapshot = {
            "snapshot_type": "link_state_snapshot",
            "timestamp": ts,
            "trigger_commodities": trigger_commodities,
            "failed_link": list(failed_link) if failed_link is not None else None,
            "reason": reason,
            "failed_targets": failed_targets if failed_targets is not None else [],
            "link_state": self._serialize_switch_link_state_only()
        }

        filename = f"reroute_{int(ts)}_link_state.json"
        path = os.path.join(SNAPSHOT_DIR, filename)

        with open(path, "w", encoding="utf-8") as f:
            json.dump(snapshot, f, ensure_ascii=False, indent=4)

        self.logger.info(f"[snapshot] saved link state snapshot: {path}")
        return path
    
    def save_reroute_snapshots(self, trigger_commodities, failed_link=None, reason="unknown", failed_targets=None):
        DEBUG_DIR = "simulation_result/debug"
        SNAPSHOT_DIR = os.path.join(DEBUG_DIR, "reroute_snapshots")
        os.makedirs(SNAPSHOT_DIR, exist_ok=True)

        self.capture_original_demands_if_needed()

        ts = int(time.time())

        commodities_snapshot = {
            "snapshot_type": "commodities_snapshot",
            "timestamp": ts,
            "trigger_commodities": trigger_commodities,
            "failed_link": list(failed_link) if failed_link is not None else None,
            "reason": reason,
            "failed_targets": failed_targets if failed_targets is not None else [],
            "commodities": self._serialize_all_commodities_minimal()
        }

        commodities_path = os.path.join(SNAPSHOT_DIR, f"reroute_{ts}_commodities.json")
        with open(commodities_path, "w", encoding="utf-8") as f:
            json.dump(commodities_snapshot, f, ensure_ascii=False, indent=4)

        link_state_snapshot = {
            "snapshot_type": "link_state_snapshot",
            "timestamp": ts,
            "trigger_commodities": trigger_commodities,
            "failed_link": list(failed_link) if failed_link is not None else None,
            "reason": reason,
            "failed_targets": failed_targets if failed_targets is not None else [],
            "link_state": self._serialize_switch_link_state_only()
        }

        link_state_path = os.path.join(SNAPSHOT_DIR, f"reroute_{ts}_link_state.json")
        with open(link_state_path, "w", encoding="utf-8") as f:
            json.dump(link_state_snapshot, f, ensure_ascii=False, indent=4)

        self.logger.info(f"[snapshot] saved commodities snapshot: {commodities_path}")
        self.logger.info(f"[snapshot] saved link state snapshot: {link_state_path}")

        return {
            "commodities_snapshot": commodities_path,
            "link_state_snapshot": link_state_path
        }
    
    def update_link_state_on_pause(self, link_key, now, window_sec=50.0):
        DEBUG_DIR = "simulation_result/debug"
        os.makedirs(DEBUG_DIR, exist_ok=True)
        update_link_PATH = os.path.join(DEBUG_DIR, "update_link.txt")

        st = self.topo.get_link_runtime_state(*link_key)
        if st is None:
            return None

        last_pause = st.get("last_pause_ts", 0)
        old_status = st.get("status", "normal")

        # 超過時間窗：視為新一批，重新從 warn 開始
        # if last_pause <= 0 or (now - last_pause) > window_sec:
        #     st["status"] = "warn"
        # else:
        # 同一批內才往上推進 state chain
        if old_status == "normal":
            st["status"] = "warn"
        elif old_status == "warn":
            st["status"] = "hot"
        elif old_status == "hot":
            st["status"] = "critical"
        else:
            st["status"] = "critical"

        st["last_pause_ts"] = now

        # with open(update_link_PATH, "a", encoding="utf-8") as f:
        #     f.write(
        #         f"[pause] link={link_key}, "
        #         f"last_pause={last_pause}, "
        #         f"now={now}, "
        #         f"old_status={old_status}, "
        #         f"new_status={st['status']}, "
        #         f"consecutive_pause={st['consecutive_pause']}\n"
        #     )

        

        with open(update_link_PATH, "a", encoding="utf-8") as f:
            f.write(f"link {link_key} : {st}\n")

        return st

    def get_reweight_delta_from_link_state(self, st):
        status = st.get("status", "normal")

        if status == "warn":
            return 1.0
        elif status == "hot":
            return 2.0
        elif status == "critical":
            return 3.0
        else:
            return 1.0
            
    
    def test(self):
        # test function
        pass

    def _is_host_node(self, x):
        return isinstance(x, str) and x.startswith("h")

    def _is_switch_node(self, x):
        return not self._is_host_node(x)

    def _is_switch_switch_link(self, link_key):
        if not link_key or len(link_key) != 2:
            return False
        u, v = link_key
        return self._is_switch_node(u) and self._is_switch_node(v)

    
    def find_reweight_targets_for_link(self, link_key, affected):
        # """
        # 回傳需要 reweight 的 target list
        # 每個 target = {
        #     "commodity": commodity_name,
        #     "tree_idx": congested_tree_idx,
        #     "group_key": (node, inport, commodity_name),
        #     "meta": meta,
        # }
        # """
        targets = []
        seen = set()

        for commodity_name, congested_tree_idx in affected:
            for group_key, meta in self.group_runtime.items():
                node, inport, cname = group_key
                if cname != commodity_name:
                    continue

                # 只允許真正可調的 group
                if meta.get("type") != "SELECT_FIRST":
                    continue

                tree_map = meta.get("tree_map", {})
                if not tree_map:
                    continue

                # 這個 SELECT_FIRST 至少要包含 congested tree
                found_tree = False
                for t_idx in tree_map.keys():
                    t = int(t_idx) if isinstance(t_idx, str) else t_idx
                    if t == congested_tree_idx:
                        found_tree = True
                        break

                if not found_tree:
                    continue

                # 目前先用簡化版：只要這個 SELECT_FIRST 有該 tree，就視為可調
                sig = (commodity_name, node, inport, congested_tree_idx)
                if sig in seen:
                    continue
                seen.add(sig)

                targets.append({
                    "commodity": commodity_name,
                    "tree_idx": congested_tree_idx,
                    "group_key": group_key,
                    "meta": meta,
                })

        return targets


    def compute_max_shift_delta_for_tree(self, commodity_name, target_tree_idx):
        info = self.commodity_runtime.get(commodity_name)
        if not info:
            return 0.0

        tree_paths = info.get("tree_paths", {})
        path_links = tree_paths.get(int(target_tree_idx), [])
        if not path_links:
            return 0.0

        max_delta = float("inf")

        for (u, v) in path_links:
            if not self._is_switch_switch_link((u, v)):
                continue
            st = self.topo.get_link_runtime_state(u, v)
            if st is None:
                return 0.0

            # 新增：替代 path 本身也已經很熱，就不接
            if st.get("status") in {"hot", "critical"}:
                return 0.0

            slack = st.get("slack_capacity")
            borrowed = st.get("borrowed_load")

            if slack is None:
                return 0.0

            available_extra = slack - borrowed
            max_delta = min(max_delta, available_extra)

        if max_delta == float("inf"):
            return 0.0

        return max(0.0, max_delta)
    
    def apply_borrowed_load_to_tree(self, commodity_name, target_tree_idx, delta):
        DEBUG_DIR = "simulation_result/debug"
        os.makedirs(DEBUG_DIR, exist_ok=True)
        borrowed_load_PATH = os.path.join(DEBUG_DIR, "borrowed_load.txt")
        info = self.commodity_runtime.get(commodity_name)
        if not info:
            return

        tree_paths = info.get("tree_paths", {})
        path_links = tree_paths.get(int(target_tree_idx), [])
        if not path_links:
            return

        for (u, v) in path_links:
            st = self.topo.get_link_runtime_state(u, v)
            if st is None:
                continue
            st["borrowed_load"] = st.get("borrowed_load") + float(delta)
            with open(borrowed_load_PATH, "a", encoding="utf-8") as f:
                f.write(f"[link]+{delta}:{u,v}->{st}\n")

    
    def get_tree_dst_set(self, commodity_name, tree_idx):
            # """
            # 回傳某個 commodity 的某棵 tree 所涵蓋的 destination host set
            # 例如 {"h3", "h5", "h7"}
            # """
            result = set()

            # 你要依你 group_db / commodity_runtime 的實際結構改這裡
            commodity = self.group_db.commodities.get(commodity_name)
            if commodity is None:
                return result

            # 假設 commodity.groups[tree_idx] 或類似結構可取到一棵 tree
            groups = getattr(commodity, "groups", None)
            if groups is None:
                groups = getattr(commodity, "paths", None)

            if not groups or tree_idx >= len(groups):
                return result

            tree_obj = groups[tree_idx]

            # 如果 tree_obj 裡直接有 dsts
            if isinstance(tree_obj, dict):
                if "dsts" in tree_obj:
                    return set(tree_obj["dsts"])
                if "destinations" in tree_obj:
                    return set(tree_obj["destinations"])

                # 若是 path edge list，就從 host 節點推 dst
                for u, v in tree_obj.items() if hasattr(tree_obj, "items") else []:
                    if isinstance(v, str) and v.startswith("h"):
                        result.add(v)

            return result
        
    def rebalance_commodity(self, commodity_name, congested_tree_idx, link_key):


        DEBUG_DIR = "simulation_result/debug"
        os.makedirs(DEBUG_DIR, exist_ok=True)
        rebalance_PATH = os.path.join(DEBUG_DIR, "rebalance.txt")
        commodity_runtime_PATH = os.path.join(DEBUG_DIR, "commodity_runtime.txt")

        info = self.commodity_runtime.get(commodity_name)
        if info is None:
            self.logger.warning(f"[rebalance] commodity_runtime missing for {commodity_name}")
            return False

        weights = info.get("current_weights") or info.get("initial_weights")
        if not weights:
            self.logger.warning(f"[rebalance] {commodity_name} weights invalid: {weights}")
            return False

        weights = [int(w) for w in weights]
        n = len(weights)

        t = int(congested_tree_idx)
        if t < 0 or t >= n:
            self.logger.warning(f"[rebalance] invalid congested_tree_idx={congested_tree_idx}, weights={weights}")
            return False

        st = self.topo.get_link_runtime_state(*link_key)
        if st is None:
            return False

        total = sum(weights)
        if total <= 0:
            return False

        # 這次理論上想移多少
        wanted_delta = int(self.get_reweight_delta_from_link_state(st))
        if wanted_delta <= 0:
            return False

        # congested tree 至少保留 1
        available_on_congested = max(0, weights[t] - 1)
        if available_on_congested <= 0:
            self.logger.info(
                f"[rebalance] {commodity_name}: congested tree {t} has no removable load, "
                f"weights={weights}"
            )
            return False

        # 對所有其他 tree 算 slack
        # candidate_slacks = {}
        # for i in range(n):
        #     if i == t:
        #         continue

        #     slack_i = self.compute_max_shift_delta_for_tree(commodity_name, i)
        #     slack_i = int(math.floor(slack_i))

        #     if slack_i > 0:
        #         candidate_slacks[i] = slack_i
        # 先拿 congested tree 的 dst set
        congested_dst_set = self.get_tree_dst_set(commodity_name, t)

        candidate_slacks = {}
        for i in range(n):
            if i == t:
                continue

            helper_dst_set = self.get_tree_dst_set(commodity_name, i)

            # 只有當 congested tree 的 dst 是 helper tree 的 subset，才允許幫忙
            if not congested_dst_set.issubset(helper_dst_set):
                self.logger.info(
                    f"[rebalance] {commodity_name}: tree{i} skipped, "
                    f"dst condition not match. congested_dst={sorted(congested_dst_set)}, "
                    f"helper_dst={sorted(helper_dst_set)}"
                )
                continue

            slack_i = self.compute_max_shift_delta_for_tree(commodity_name, i)
            slack_i = int(math.floor(slack_i))

            if slack_i > 0:
                candidate_slacks[i] = slack_i

        if not candidate_slacks:
            self.logger.info(
                f"[rebalance] {commodity_name}: no target tree has slack, weights={weights}"
            )
            with open(rebalance_PATH, "a", encoding="utf-8") as f:
                f.write(f"[rebalance] {commodity_name}: no target tree has slack, weights={weights}\n")
            return False

        # total_slack = sum(candidate_slacks.values())

        # # 這次真正能移的總量
        # shift_total = min(wanted_delta, available_on_congested, total_slack)
        # shift_total = int(shift_total)

        # if shift_total <= 0:
        #     self.logger.info(
        #         f"[rebalance] {commodity_name}: shift_total<=0 "
        #         f"(wanted={wanted_delta}, available={available_on_congested}, total_slack={total_slack})"
        #     )
        #     return False

        total_slack = sum(candidate_slacks.values())

        # 若總 slack 不足以滿足這次需要移動的量，直接交給 reroute
        # 只要任一關鍵條件不足，就不要做局部 rebalance
        if total_slack < wanted_delta or available_on_congested < wanted_delta:
            self.logger.info(
                f"[rebalance] {commodity_name}: rebalance not enough, escalate to reroute "
                f"(wanted={wanted_delta}, available={available_on_congested}, total_slack={total_slack})"
            )
            with open(rebalance_PATH, "a", encoding="utf-8") as f:
                f.write(
                    f"[rebalance] {commodity_name}: rebalance not enough, escalate to reroute "
                    f"(wanted={wanted_delta}, available={available_on_congested}, total_slack={total_slack})\n"
                )
            return False

        # 這次真正能移的總量
        shift_total = min(wanted_delta, available_on_congested, total_slack)
        shift_total = int(shift_total)

        if shift_total <= 0:
            self.logger.info(
                f"[rebalance] {commodity_name}: shift_total<=0 "
                f"(wanted={wanted_delta}, available={available_on_congested}, total_slack={total_slack})"
            )
            return False

        old_weights = list(weights)
        new_weights = list(weights)

        # 分配結果：每個 target tree 實際拿到多少
        assigned = {i: 0 for i in candidate_slacks.keys()}

        # Round-robin 分配，避免全灌到單一 tree
        remain = shift_total
        target_order = sorted(candidate_slacks.keys(), key=lambda i: candidate_slacks[i], reverse=True)

        while remain > 0:
            progressed = False
            for i in target_order:
                if remain <= 0:
                    break
                if assigned[i] < candidate_slacks[i]:
                    assigned[i] += 1
                    remain -= 1
                    progressed = True
            if not progressed:
                break

        actual_shift = sum(assigned.values())
        if actual_shift <= 0:
            return False

        # 更新 congested tree
        new_weights[t] -= actual_shift

        # 更新其他 tree
        for i, d in assigned.items():
            new_weights[i] += d

        # ===== 最後安全檢查 =====
        if new_weights[t] < 1:
            self.logger.warning(
                f"[rebalance] BUG prevented: congested tree would go below 1. "
                f"old={old_weights}, new={new_weights}, assigned={assigned}"
            )
            return False

        if any(w < 0 for w in new_weights):
            self.logger.warning(
                f"[rebalance] BUG prevented: negative weight detected. "
                f"old={old_weights}, new={new_weights}, assigned={assigned}"
            )
            return False

        if sum(new_weights) != sum(old_weights):
            self.logger.warning(
                f"[rebalance] BUG prevented: total weight changed. "
                f"old={old_weights}, new={new_weights}, assigned={assigned}"
            )
            return False

        if new_weights == old_weights:
            return False

        info["current_weights"] = new_weights

        # 更新每棵被借入的 tree 的 borrowed_load
        for i, d in assigned.items():
            if d > 0:
                self.apply_borrowed_load_to_tree(commodity_name, i, d)

        with open(commodity_runtime_PATH, "a", encoding="utf-8") as f:
            json.dump({commodity_name: self.commodity_runtime[commodity_name]}, f, ensure_ascii=False, indent=4)
            f.write("\n")

        self.logger.info(
            f"[rebalance] {commodity_name}: {old_weights} -> {new_weights} "
            f"(tree{t} congested, assigned={assigned}, actual_shift={actual_shift}, "
            f"wanted={wanted_delta}, available={available_on_congested}, total_slack={total_slack})"
        )

        with open(rebalance_PATH, "a", encoding="utf-8") as f:
            f.write(
                f"[rebalance] {commodity_name}: {old_weights} -> {new_weights} "
                f"(tree{t} congested, assigned={assigned}, actual_shift={actual_shift}, "
                f"wanted={wanted_delta}, available={available_on_congested}, total_slack={total_slack})\n"
            )

        return True
    

    def update_single_group(self, group_key):


        meta = self.group_runtime.get(group_key)
        if meta is None:
            return

        if meta.get("type") != "SELECT_FIRST":
            return

        commodity_name = meta["commodity"]
        info = self.commodity_runtime.get(commodity_name)
        if info is None:
            return

        weights = info.get("current_weights")
        if not weights:
            return

        node, inport, cname = group_key
        dp = self.topo.get_datapath(node)
        if dp is None:
            return

        gid = meta["group_id"]
        tree_map = meta["tree_map"]
        prefix_map = meta.get("tree_prefix_map")
        mask = meta.get("tree_mask")

        if not prefix_map or mask is None:
            self.logger.warning(f"[update_group] missing prefix_map/mask for {group_key}")
            return

        parser = dp.ofproto_parser
        port_weight_action_list = []

        for t_idx, out_list in tree_map.items():
            t = int(t_idx) if isinstance(t_idx, str) else t_idx
            if not out_list:
                continue

            out_port = out_list[0][0]

            w = int(weights[t]) if t < len(weights) else 1
            if w <= 0:
                w = 1

            prefix = prefix_map.get(t)
            if prefix is None:
                continue

            mark_action = parser.OFPActionSetField(ipv6_flabel=(prefix, mask))
            port_weight_action_list.append((out_port, w, mark_action))

        if not port_weight_action_list:
            return

        self.send_group_selection_method_with_mark(
            dp,
            port_weight_action_list,
            gid,
            command=dp.ofproto.OFPGC_MODIFY
        )


    def handle_pause_event(self, datapath, in_port, pkt=None, msg=None):

        if getattr(self, "eval_mode", "mine") == "ecmp" or getattr(self, "eval_mode", "mine") == "edst":
            self.logger.info("[ECMP] or [EDST] pause frame received; ignore reweight/reroute.")
            return

        DEBUG_DIR = "simulation_result/debug"
        os.makedirs(DEBUG_DIR, exist_ok=True)
        handle_pause_PATH = os.path.join(DEBUG_DIR, "handle_pause.txt")
        link_after_reweight_PATH = os.path.join(DEBUG_DIR, "link_after_reweight.txt")

        link_key = self.topo.get_link_by_port(datapath.id, in_port)

        if link_key is None:
            self.logger.warning(f"[pause] cannot map dpid={datapath.id}, in_port={in_port} to link")
            with open(handle_pause_PATH, "a", encoding="utf-8") as f:
                f.write(f"[FAIL] map dpid={datapath.id}, in_port={in_port} -> link=None\n")
            return

        # 只處理 switch-switch link
        if not self._is_switch_switch_link(link_key):
            with open(handle_pause_PATH, "a", encoding="utf-8") as f:
                f.write(f"[pause] skip non-switch-link {link_key}\n")
            return

        now = time.time()

        # 先確定最後使用的方向
        affected = self.link_to_trees.get(link_key, [])
        if not affected:
            rev = (link_key[1], link_key[0])
            affected = self.link_to_trees.get(rev, [])
            if affected:
                link_key = rev

        self.logger.info(f"[pause] mapped dpid={datapath.id}, in_port={in_port} -> final link={link_key}")
        with open(handle_pause_PATH, "a", encoding="utf-8") as f:
            f.write(f"[OK] mapped to final link {link_key}\n")
            f.write(f"[pause] affected={affected}\n")

        if not affected:
            return

        # cooldown
        st = self.topo.get_link_runtime_state(*link_key)
        if st is not None:
            last = st.get("last_rebalance_ts", 0)
            if now - last < 10:
                with open(handle_pause_PATH, "a", encoding="utf-8") as f:
                    f.write(f"[pause] cooldown skip, link={link_key}, last_rebalance_ts={last}\n")
                return

            st = self.update_link_state_on_pause(link_key, now)

        # 如果這條 link 本來就是幫忙 path，而且現在也出現 pause，
        # 視為 reweight cascade failure，直接升級 reroute
        if st is not None and st.get("borrowed_load", 0) > 0:
            with open(handle_pause_PATH, "a", encoding="utf-8") as f:
                f.write(
                    f"[pause] borrowed path congested, link={link_key}, "
                    f"borrowed_load={st.get('borrowed_load')}, "
                    f"affected={affected}\n"
                )

            # self.mark_affected_trees_reroute_needed(
            #     link_key,
            #     affected,
            #     reason="borrowed_path_pause"
            # )
            self.mark_link_reroute_needed(
                link_key,
                reason="borrowed_path_pause",
                bump_penalty=True
            )
            return

        targets = self.find_reweight_targets_for_link(link_key, affected)

        self.logger.info(
            f"[pause] reweight_targets={[(x['commodity'], x['tree_idx'], x['group_key']) for x in targets]}"
        )
        with open(handle_pause_PATH, "a", encoding="utf-8") as f:
            f.write(
                f"[time]: {now} [pause] reweight_targets="
                f"{[(x['commodity'], x['tree_idx'], x['group_key']) for x in targets]}\n"
            )

        # 沒有可調整 target 時，才退回用 affected
        if not targets:
            if st is not None:
                self.mark_link_reroute_needed(
                    link_key,
                    reason="no_adjustable_target",
                    bump_penalty=True
                )
                self.schedule_reroute_from_snapshots(snapshot_paths, delay=5.0)
                # self.mark_affected_trees_reroute_needed(
                #     link_key,
                #     affected,
                #     reason="no_adjustable_target"
                # )
            return

        touched_groups = []
        success_targets = []
        failed_targets = []

        for target in targets:
            commodity_name = target["commodity"]
            congested_tree_idx = target["tree_idx"]
            group_key = target["group_key"]

            changed = self.rebalance_commodity(commodity_name, congested_tree_idx, link_key)
            if changed:
                touched_groups.append(group_key)
                success_targets.append((commodity_name, congested_tree_idx))
            else:
                failed_targets.append((commodity_name, congested_tree_idx))

        # 成功的 group 才更新
        for group_key in touched_groups:
            self.update_single_group(group_key)

        # 只要有任一個成功，就更新 last_rebalance_ts
        if success_targets and st is not None:
            st["last_rebalance_ts"] = now

        with open(link_after_reweight_PATH, "a", encoding="utf-8") as f:
            f.write(f"{st}\n")

        with open(handle_pause_PATH, "a", encoding="utf-8") as f:
            f.write(f"[pause] success_targets={success_targets}\n")
            f.write(f"[pause] failed_targets={failed_targets}\n")

        # 只標記真正 reweight 失敗的那些 link
        if failed_targets and st is not None:
            newly_marked = self.mark_link_reroute_needed(
                link_key,
                reason="rebalance_failed",
                bump_penalty=True
            )

            if newly_marked:
                trigger_commodities = sorted(list({commodity_name for commodity_name, _tree_idx in failed_targets}))

                snapshot_paths = self.save_reroute_snapshots(
                    trigger_commodities=trigger_commodities,
                    failed_link=link_key,
                    reason="rebalance_failed",
                    failed_targets=failed_targets
                )

                

                with open(handle_pause_PATH, "a", encoding="utf-8") as f:
                    f.write(
                        f"[pause] commodities snapshot saved: "
                        f"{snapshot_paths['commodities_snapshot']}\n"
                    )
                    f.write(
                        f"[pause] link state snapshot saved: "
                        f"{snapshot_paths['link_state_snapshot']}\n"
                    )

                self.schedule_reroute_from_snapshots(snapshot_paths, delay=5.0)
            else:
                with open(handle_pause_PATH, "a", encoding="utf-8") as f:
                    f.write(
                        f"[pause] snapshot skipped because link {link_key} "
                        f"was already reroute_needed\n"
                    )

    
    

    

    def mark_link_reroute_needed(self, link_key, reason="unknown", bump_penalty=True):
        DEBUG_DIR = "simulation_result/debug"
        os.makedirs(DEBUG_DIR, exist_ok=True)
        reroute_PATH = os.path.join(DEBUG_DIR, "reroute.txt")

        st = self.topo.get_link_runtime_state(*link_key)
        if st is None:
            return False

        already_marked = st.get("reroute_needed", False)
        if already_marked:
            return False

        st["reroute_needed"] = True
        st["status"] = "critical"

        if bump_penalty:
            st["penalty_level"] = st.get("penalty_level", 0) + 1

        with open(reroute_PATH, "a", encoding="utf-8") as f:
            f.write(f"[reroute] link={link_key}, reason={reason}, state={st}\n")

        return True

    def mark_affected_trees_reroute_needed(self, failed_link_key, affected, reason="unknown"):
        DEBUG_DIR = "simulation_result/debug"
        os.makedirs(DEBUG_DIR, exist_ok=True)
        reroute_tree_PATH = os.path.join(DEBUG_DIR, "reroute_tree.txt")

        touched_links = set()
        touched_trees = []

        # 先收集這次事件中，所有受影響 tree 上的 links
        for commodity_name, tree_idx in affected:
            info = self.commodity_runtime.get(commodity_name)
            if not info:
                continue

            tree_paths = info.get("tree_paths", {})
            path_links = tree_paths.get(int(tree_idx), [])
            if not path_links:
                continue

            touched_trees.append((commodity_name, int(tree_idx)))

            for (u, v) in path_links:
                if self._is_switch_switch_link((u, v)):
                    touched_links.add((u, v))

        # 保險：至少把原始失敗 link 本身也納進去
        # touched_links.add(failed_link_key)
        if self._is_switch_switch_link(failed_link_key):
            touched_links.add(failed_link_key)

        with open(reroute_tree_PATH, "a", encoding="utf-8") as f:
            f.write(
                f"[reroute-tree] failed_link={failed_link_key}, "
                f"affected={affected}, "
                f"touched_trees={touched_trees}, "
                f"touched_links={sorted(list(touched_links))},"
                f"reason={reason}\n"
            )

        # 同一次事件中，每條 link 只標一次、只加一次 penalty
        for uv in touched_links:
            self.mark_link_reroute_needed(uv, reason=reason, bump_penalty=True)

    
    

    
    #我沒有做修改，暫時沒有用到
    def write_multicast_to_switch(self, src, dsts, src_ip, dst_ip, curr_node_id):
        """
        被動函數，負責 Multicast 部分
        封包被 packet in 到 Controller 後，被動的計算 Multicast 傳送方式
        通常 packet in 的 switch 都會是 host 連接的第一個 switch，因為一開始就不知道要如何傳送，switch 會直接問 controller
        所以這裡的 curr node id 通常指的是連接 host 的第一個 switch
        這個函式進行
        1. 計算 MPMC 演算法，得出這個 commodity 的 spanning tree 組合 
        2. 將演算法的結果，寫入到需要用到的 switch 中 
        """

        curr_node_id = str(curr_node_id)

        links = [(u, v) for u, v in self.topo.get_links().keys()]
        algo = myAlgorithm(self.topo.get_nodes())
        algo.set_default_capacity_link(links)
        algo.set_default_commodity(src, dsts)
        path = algo.run(1, 1)

        flow_inport_to_switch = {}
        flow_out_port = {}
        nodes = set()

        print(f"algorithm path result: {path}")
        name = algo.get_default_commodity_name()
        
        for u, v in path[name][0].keys():
            port_u, port_v = self.topo.get_link(u, v)
            flow_out_port.setdefault(u, []).append((port_u, 1))
            flow_inport_to_switch[v] = port_v

            if not u.startswith('h'):
                nodes.add(u)
            if not v.startswith('h'):
                nodes.add(v)
        
        for node in nodes:
            print(f" Setting Rule in switch{node}")
            dp = self.topo.get_datapath(node)
            out_port_list = flow_out_port[node]
            inport = flow_inport_to_switch[node]
            group_id = self.group_id_counter

            if len(out_port_list) > 1:
                self.send_group_multicast_method(dp, out_port_list, group_id)
            else:
                self.send_group_selection_method(dp, out_port_list, group_id)

                    
                        # self.send_flowMod_to_switch(dp, inport, group_id, multi_ip)
            self.send_flowMod_to_switch(
                            dp, 
                            inport, 
                            group_id, 
                            src_ip=src_ip,
                            multi_ip=dst_ip)
                    
            self.group_id_counter+=1

        print(f"curr node:{curr_node_id}")
        print(f"flow out port:{flow_out_port[curr_node_id]}")
        return [port for port, _ in flow_out_port.get(curr_node_id, [])]


 
    def apply_instruction_to_switch(self, name_list):
        self.logger.info(f"send {name_list} to switch")

        DEBUG_DIR = "simulation_result/debug"
        os.makedirs(DEBUG_DIR, exist_ok=True)
        link_to_trees_PATH = os.path.join(DEBUG_DIR, "link_to_trees.txt")
        commodity_runtime_PATH = os.path.join(DEBUG_DIR, "commodity_runtime.txt")
        group_runtime_PATH = os.path.join(DEBUG_DIR, "group_runtime.txt")

        def _node_sort_key(x):
            # s1,s2,... 排序；其他照字串
            if isinstance(x, str) and x.startswith('s') and x[1:].isdigit():
                return (0, int(x[1:]))
            return (1, str(x))

        def _build_tree_distances(per_tree_edges, per_tree_root):
            """
            per_tree_edges[t] = list of directed edges (u,v) among switches (no host)
            dist[t][node] = hop distance from root switch along directed edges
            """
            dist = {}
            for t_idx, edges in per_tree_edges.items():
                root_info = per_tree_root.get(t_idx)
                if not root_info:
                    dist[t_idx] = {}
                    continue
                root = root_info["node"]

                adj = {}
                for u, v in edges:
                    adj.setdefault(u, []).append(v)

                # BFS
                from collections import deque
                d = {root: 0}
                q = deque([root])
                while q:
                    u = q.popleft()
                    for v in adj.get(u, []):
                        if v not in d:
                            d[v] = d[u] + 1
                            q.append(v)
                dist[t_idx] = d
            return dist

        def _pick_first_select_point(decision_map, tree_dist):
            """
            從所有可 SELECT 的 (node,inport) 候選點中，選「離 source(root) 最近」的那個當 first_select_point
            候選點：len(out_port_weight) >= 2 且 fanout_trees 為空（因為 fanout 走 ALL）
            """
            best = None  # (min_dist, node_sort_key, inport, (node,inport))
            for (node, inport), info in decision_map.items():
                if info["fanout_trees"]:
                    continue
                if len(info["out_port_weight"]) < 2:
                    continue

                # 這個點牽涉到哪些 tree：tree_map.keys()
                min_d = None
                for t in info["tree_map"].keys():
                    d = tree_dist.get(t, {}).get(node, None)
                    if d is None:
                        continue
                    if (min_d is None) or (d < min_d):
                        min_d = d

                # 若完全算不到距離，就給很大（但通常不會）
                if min_d is None:
                    min_d = 10**9

                cand = (min_d, _node_sort_key(node), int(inport), (node, inport))
                if best is None or cand < best:
                    best = cand

            return best[-1] if best else None

        def _is_after_split_for_tree(node, t_idx, first_select_point, tree_dist):
            """
            判斷 node 在 tree t_idx 上是否「在 first_select_point 之後」
            用 hop distance 比較：dist(node) > dist(split_node)
            """
            if first_select_point is None:
                return False
            split_node, _ = first_select_point
            dmap = tree_dist.get(t_idx, {})
            dn = dmap.get(node, None)
            ds = dmap.get(split_node, None)
            if dn is None or ds is None:
                return False
            return dn > ds
        for name in name_list:
            commodity_group_list = self.group_db.get_commodity_group_list(name)
            if not commodity_group_list:
                continue

            src = self.group_db.get_src(name)
            dsts = self.group_db.get_dsts(name)

            # ===== Phase 0: 收集 per-tree 資訊 =====
            per_tree_out_ports = []
            per_tree_inport = []
            commodity_nodes = set()
            per_tree_flabel = []
            per_tree_mask = []
            per_tree_ipv6 = []
            per_tree_root = {}

            # 用來算 hop distance 的 directed edges（只收 switch->switch）
            per_tree_edges = {}

            # 新增：記錄每棵 tree 的完整路徑 links
            per_tree_path_links = {}

            # 新增：記錄每棵 tree 的完整路徑 links + bw
            per_tree_path_links_with_bw = {}

            for t_idx, group in enumerate(commodity_group_list):
                flow_inport_to_switch = {}
                flow_out_port = {}
                nodes = set()

                per_tree_edges.setdefault(t_idx, [])
                per_tree_path_links.setdefault(t_idx, [])
                per_tree_path_links_with_bw.setdefault(t_idx, [])

                for (u, v), bw in group.get_path().items():
                    port_u, port_v = self.topo.get_link(u, v)

                    flow_out_port.setdefault(u, []).append((port_u, bw))
                    flow_inport_to_switch[v] = port_v

                    self.link_to_trees.setdefault((u, v), []).append((name, t_idx))
                    # self.link_to_trees.setdefault((v, u), []).append((name, t_idx))

                    with open(link_to_trees_PATH, "a", encoding="utf-8") as f:
                        f.write(f"link{u,v} : {name},{t_idx}\n")

                    # 新增：完整 tree path
                    per_tree_path_links[t_idx].append((u, v))
                    per_tree_path_links_with_bw[t_idx].append(((u, v), bw))

                    if not u.startswith('h'):
                        nodes.add(u)
                    if not v.startswith('h'):
                        nodes.add(v)

                    # root: host -> switch
                    if u.startswith('h') and not v.startswith('h'):
                        per_tree_root[t_idx] = {"node": v, "inport": port_v}

                    # directed edges for distance (switch->switch only)
                    if (not u.startswith('h')) and (not v.startswith('h')):
                        per_tree_edges[t_idx].append((u, v))

                ipv6_addr = group.get_ipv6()
                flabel = group.get_flabel()
                mask = group.get_flabel_mask()

                self.logger.info(f"[tree {t_idx}] ipv6:{ipv6_addr}, flabel:{hex(flabel)}, mask:{hex(mask)}")

                commodity_nodes |= nodes
                per_tree_out_ports.append(flow_out_port)
                per_tree_inport.append(flow_inport_to_switch)
                per_tree_flabel.append(flabel)
                per_tree_mask.append(mask)
                per_tree_ipv6.append(ipv6_addr)

            ipv6_addr = per_tree_ipv6[0]
            num_trees = len(commodity_group_list)

            # runtime 記錄
            self.commodity_runtime[name] = {
                "src": src,
                "dsts": dsts,
                "group_ipv6": ipv6_addr,
                "group_dport": self.group_db.get_dst_commodity_port(name),
                "initial_weights": self.group_db.get_bandwidth_list(name)[:],
                "current_weights": self.group_db.get_bandwidth_list(name)[:],
                "tree_count": num_trees,

                # 新增
                "tree_paths": {
                    int(t_idx): per_tree_path_links[t_idx][:]
                    for t_idx in per_tree_path_links
                },
                "tree_link_bw": {
                    int(t_idx): per_tree_path_links_with_bw[t_idx][:]
                    for t_idx in per_tree_path_links_with_bw
                }
            }
        
            with open(commodity_runtime_PATH, "a", encoding="utf-8") as f:
                json.dump(self.commodity_runtime[name], f, ensure_ascii=False, indent=4)

            # ===== Phase 1: 分析每個 (node,inport) 的 tree_map / fanout / out_port_weight，不下發 =====
            decision_map = {}  # (node,inport) -> dict(tree_map, fanout_trees, out_port_weight)
            # 也順便算每棵 tree 的 hop distance
            tree_dist = _build_tree_distances(per_tree_edges, per_tree_root)

            for node in commodity_nodes:
                dp = self.topo.get_datapath(node)
                if dp is None:
                    continue

                inport_to_tree_out = {}
                for t_idx in range(num_trees):
                    flow_out_port = per_tree_out_ports[t_idx]
                    flow_inport_to_switch = per_tree_inport[t_idx]

                    if node not in flow_out_port:
                        continue

                    root_info = per_tree_root.get(t_idx)
                    if root_info and root_info["node"] == node:
                        inport = root_info["inport"]
                    else:
                        inport = flow_inport_to_switch.get(node, None)

                    if inport is None:
                        continue

                    out_port_list = flow_out_port.get(node, [])
                    inport_to_tree_out.setdefault(inport, {})
                    inport_to_tree_out[inport][t_idx] = out_port_list

                for inport, tree_map in inport_to_tree_out.items():
                    # fanout trees
                    fanout_trees = []
                    for t_idx, out_port_list in tree_map.items():
                        uniq_ports = set([p for (p, _) in out_port_list])
                        if len(uniq_ports) >= 2:
                            fanout_trees.append(t_idx)

                    # out_port_weight (for select-candidate detection)
                    out_port_weight = {}
                    for t_idx, out_port_list in tree_map.items():
                        if not out_port_list:
                            continue
                        for (p, bw) in out_port_list:
                            out_port_weight[p] = out_port_weight.get(p, 0) + bw

                    decision_map[(node, inport)] = {
                        "tree_map": tree_map,
                        "fanout_trees": fanout_trees,
                        "out_port_weight": out_port_weight,
                    }

            # 找第一次真正 SELECT 分流點（離 source 最近）
            first_select_point = _pick_first_select_point(decision_map, tree_dist)
            self.logger.info(f"[first_select_point] {name}: {first_select_point}")

            # ===== Phase 2: 依 first_select_point 下發（不再依賴遍歷順序狀態）=====
            # 為了 deterministic，下發順序用「距離 + node排序 + inport」排序
            def _apply_sort_key(item):
                (node, inport), info = item
                # 用所有牽涉 tree 的最小距離當排序參考
                min_d = None
                for t in info["tree_map"].keys():
                    d = tree_dist.get(t, {}).get(node, None)
                    if d is None:
                        continue
                    if min_d is None or d < min_d:
                        min_d = d
                if min_d is None:
                    min_d = 10**9
                return (min_d, _node_sort_key(node), int(inport))

            had_split=False
            for (node, inport), info in sorted(decision_map.items(), key=_apply_sort_key):
                dp = self.topo.get_datapath(node)
                if dp is None:
                    continue

                tree_map = info["tree_map"]
                fanout_trees = info["fanout_trees"]
                out_port_weight = info["out_port_weight"]

                # --- 1) fan-out => ALL (tree-specific) ---
                if fanout_trees:
                    for t_idx in fanout_trees:
                        out_port_list = tree_map[t_idx]
                        group_id = self.group_id_counter
                        self.group_id_counter += 1

                        root_info = per_tree_root.get(t_idx)
                        is_root = (
                            root_info is not None and
                            root_info["node"] == node and
                            root_info["inport"] == inport
                        )

                        # 只有 root ALL 才 mark tree id（你先前要求的）
                        self.send_group_multicast_method(
                            dp,
                            out_port_list,
                            group_id,
                            tree_idx=t_idx if is_root else None
                        )

                        # ALL flow：tree-specific match（你原本就是這樣）
                        self.send_flowMod_to_switch(
                            dp,
                            inport,
                            group_id,
                            multi_ip=ipv6_addr,
                            multi_flabel_val=per_tree_flabel[t_idx],
                            multi_flabel_mask=per_tree_mask[t_idx]
                        )
                        self.group_runtime[(node, inport, name)] = {
                            "type": "ALL",
                            "group_id": group_id,
                            "dpid": node,
                            "inport": inport,
                            "commodity": name,
                            "ipv6_addr": ipv6_addr,
                            "tree_map": tree_map
                            # "tree_prefix_map": tree_prefix_map,
                            # "tree_mask": int(self.FLOW_LABEL_TREE_MASK)
                            }

                        # runtime log
                        with open(group_runtime_PATH, "a", encoding="utf-8") as f:
                            json.dump({
                                "type": "ALL",
                                "commodity": name,
                                "dpid": node,
                                "inport": inport,
                                "tree": t_idx,
                                "group_id": group_id,
                                "is_root_all": bool(is_root),
                                "out_ports": out_port_list,
                            }, f, ensure_ascii=False, indent=4)
                    continue

                # --- 2) select-candidate: len(out_port_weight) >= 2 ---
                if len(out_port_weight) >= 2:
                    # (a) first select point => SELECT + mark tree id ; flow 不 match tree id
                    if first_select_point is not None and (node, inport) == first_select_point:
                        group_id = self.group_id_counter
                        self.group_id_counter += 1

                        parser = dp.ofproto_parser
                        new_port_list = []
                        for t_idx2, out_port_list2 in tree_map.items():
                            if not out_port_list2:
                                continue
                            p, bw = out_port_list2[0]  # 分流點：每棵 tree 對應一個 outport
                            new_port_list.append(
                                (p, bw, self._build_set_tree_prefix_action(parser, t_idx2))
                            )

                        self.send_group_selection_method_with_mark(dp, new_port_list, group_id)
                        had_split=True
                        # 這個點的 flow：不看 tree id（你要的）
                        self.send_flowMod_to_switch(dp, inport, group_id, multi_ip=ipv6_addr)
                        runtime_out_port_list = [(p, bw) for (p, bw, _) in new_port_list]

                        # runtime 紀錄（你原本 root 才記 tree_prefix_map；現在應該改成 should_mark 才記）
                        tree_prefix_map = {}
                        for t_str in tree_map.keys():
                            t = int(t_str) if isinstance(t_str, str) else t_str
                            tree_prefix_map[t] = self._get_tree_prefix20(t)

                        self.group_runtime[(node, inport, name)] = {
                            "type": "SELECT_FIRST",
                            "group_id": group_id,
                            "dpid": node,
                            "inport": inport,
                            "commodity": name,
                            "ipv6_addr": ipv6_addr,
                            "out_port_weight": dict(runtime_out_port_list),
                            "tree_map": tree_map,
                            "marked_at_first_split": True,
                            "tree_prefix_map": tree_prefix_map,
                            "tree_mask": int(self.FLOW_LABEL_TREE_MASK)
                            }
                        with open(group_runtime_PATH, "a", encoding="utf-8") as f:
                            json.dump({
                                "type": "SELECT_FIRST",
                                "commodity": name,
                                "dpid": node,
                                "inport": inport,
                                "group_id": group_id,
                                "bucket_count": len(new_port_list),
                                "tree_to_port": [(t, p) for (p, _, t) in [(x[0], x[1], tree_map.keys()) for x in []]],  # 只做佔位不重要
                            }, f, ensure_ascii=False, indent=4)
                        continue

                    # (b) NOT first select point => 禁止再 SELECT，改成 per-tree 單播（match tree id）
                    for t_idx2, out_port_list2 in tree_map.items():
                        if not out_port_list2:
                            continue

                        # 分流後你假設每棵 tree 在這裡是單播（只取第一個 outport）
                        p, bw = out_port_list2[0]

                        group_id = self.group_id_counter
                        self.group_id_counter += 1

                        # 單 bucket group 當單播
                        self.send_group_selection_method(dp, [(p, bw)], group_id)

                        # 分流後：flow match tree id（只看 prefix/mask）
                        self.send_flowMod_to_switch(
                            dp,
                            inport,
                            group_id,
                            multi_ip=ipv6_addr,
                            multi_flabel_val=self._get_tree_prefix20(t_idx2),
                            multi_flabel_mask=int(self.FLOW_LABEL_TREE_MASK),
                        )
                        self.group_runtime[(node, inport, name)] = {
                            "type": "UNICAST_AFTER_SPLIT_FROM_SELECT_CAND",
                            "group_id": group_id,
                            "dpid": node,
                            "inport": inport,
                            "commodity": name,
                            "ipv6_addr": ipv6_addr,
                            "out_port_weight": dict(runtime_out_port_list),
                            "tree_map": tree_map,
                            "tree_prefix_map": tree_prefix_map,
                            "tree_mask": int(self.FLOW_LABEL_TREE_MASK)
                            }

                        with open(group_runtime_PATH, "a", encoding="utf-8") as f:
                            json.dump({
                                "type": "UNICAST_AFTER_SPLIT_FROM_SELECT_CAND",
                                "commodity": name,
                                "dpid": node,
                                "inport": inport,
                                "tree": t_idx2,
                                "group_id": group_id,
                                "out_port": p,
                            }, f, ensure_ascii=False, indent=4)
                    continue

                # --- 3) single-exit => unicast (maybe match tree id depending on after-split) ---
                if len(out_port_weight) == 1:
                    p, w = next(iter(out_port_weight.items()))
                    group_id = self.group_id_counter
                    self.group_id_counter += 1

                    self.send_group_selection_method(dp, [(p, w)], group_id)

                    # tree_map 可能只有一棵 tree（正常），也可能是多棵都走同一出口（merge）
                    active_trees = [t for t, opl in tree_map.items() if opl]
                    if len(active_trees) == 1:
                        t_idx2 = active_trees[0]

                        # 判斷這個 node 在該 tree 上是否位於 first_select_point 之後
                        after = _is_after_split_for_tree(node, t_idx2, first_select_point, tree_dist)

                        if after or had_split == True:
                            # 分流後：match tree id
                            self.send_flowMod_to_switch(
                                dp,
                                inport,
                                group_id,
                                multi_ip=ipv6_addr,
                                multi_flabel_val=self._get_tree_prefix20(t_idx2),
                                multi_flabel_mask=int(self.FLOW_LABEL_TREE_MASK),
                            )
                            tag = "UNICAST_AFTER_SPLIT"
                        else:
                            # 分流前：不 match tree id
                            self.send_flowMod_to_switch(dp, inport, group_id, multi_ip=ipv6_addr)
                            tag = "UNICAST_BEFORE_SPLIT"
                    else:
                        # 多棵 tree 共用同一出口：保守做法仍不 match tree id（避免卡住）
                        self.send_flowMod_to_switch(dp, inport, group_id, multi_ip=ipv6_addr)
                        tag = "UNICAST_SHARED_EXIT"

                    self.group_runtime[(node, inport, name)] = {
                        "type": tag,
                        "group_id": group_id,
                        "dpid": node,
                        "inport": inport,
                        "commodity": name,
                        "ipv6_addr": ipv6_addr,
                        # "out_port_weight": dict(runtime_out_port_list),
                        # "tree_map": tree_map,
                        # "tree_prefix_map": tree_prefix_map,
                        "tree_mask": int(self.FLOW_LABEL_TREE_MASK)
                        }

                    with open(group_runtime_PATH, "a", encoding="utf-8") as f:
                        json.dump({
                            "type": tag,
                            "commodity": name,
                            "dpid": node,
                            "inport": inport,
                            "group_id": group_id,
                            "out_port": p,
                            "trees": active_trees,
                        }, f, ensure_ascii=False, indent=4)

                    continue
        



    def send_group_selection_method_with_mark(self, datapath, port_weight_action_list, group_id, command=None):

        DEBUG_DIR = "simulation_result/debug"
        os.makedirs(DEBUG_DIR, exist_ok=True)
        group_mark_path = os.path.join(DEBUG_DIR, "group_mark_cmd.txt")
        
        
        
        ofp = datapath.ofproto
        parser = datapath.ofproto_parser

        if command is None:
            command = ofp.OFPGC_ADD

        buckets = []
        bucket_id = 0

        for port, weight, mark_action in port_weight_action_list:

            actions = [
                mark_action,
                parser.OFPActionOutput(port)
            ]

            properties = [
                parser.OFPGroupBucketPropWeight(
                    type_=ofp.OFPGBPT_WEIGHT,
                    weight=int(weight)
                )
            ]

            bucket = parser.OFPBucket(
                actions=actions,
                bucket_id=bucket_id,
                properties=properties
            )

            buckets.append(bucket)
            bucket_id += 1

        property = sm_parser.OFPGroupPropExperimenter(
            type_=ofp.OFPGPT_EXPERIMENTER,
            selection_method="hash",
            selection_method_param=0,
            ipv6_flabel=sm_parser.OFP_GROUP_PROP_FIELD_MATCH_ALL_IPV6_FLABEL
        )

        req = parser.OFPGroupMod(
            datapath=datapath,
            # command=ofp.OFPGC_ADD,
            command=command,
            type_=ofp.OFPGT_SELECT,
            group_id=group_id,
            buckets=buckets,
            properties=[property]
        )

        with open(group_mark_path, "a", encoding="utf-8") as f:
            f.write(f"group: {actions}\n")
            f.write(f"request: {req}\n")


        # hexstr = self._debug_groupmod_raw(req)
        datapath.send_msg(req)



    

    def set_ssh_connect_way(self, host):
        """
        負責設定 ssh 連接方式，這裡因為每個 host 帳號密碼都一樣，所以設定比較簡單
        主要負責
        1. 確認 ssh database (ssh_connect.py) 是否存在這個 host 資料
        2. 將 ssh 帳密設定到 ssh_connect.py 中 (user:root, pw:root)
        """
        if self.sshd.check_host(host):
            return
        
        if not self.topo.get_host_single_ipv6(host):
            return
        
        self.logger.info(f"Add {host} in ssh database, ip: {self.topo.get_host_single_ipv6(host)}")

        self.sshd.add_host(
                hostname=host, 
                ip=self.topo.get_host_single_ipv6(host),
                username='root',
                password='root')
    
    def setting_commodity_ip_to_host(self, name_list):
        """
        負責設定 ssh 連接方式，這裡因為每個 host 帳號密碼都一樣，所以設定比較簡單
        主要負責
        1. 確認 ssh database (ssh_connect.py) 是否存在這個 host 資料
        2. 將 ssh 帳密設定到 ssh_connect.py 中 (user:root, pw:root)
        """
        self.logger.info(f"Start setting commodity ip to host")

        for name in name_list:
            src = self.group_db.get_src(name)
            dsts = self.group_db.get_dsts(name)
            multi_group_ip = self.group_db.get_ipv6(name)

            self.logger.info(f"name:{name}, src:{src}, dsts:{dsts}, ip:{multi_group_ip}")
            nodes = [src] + dsts

            for dst in dsts:
                self.set_ssh_connect_way(dst)
                self.sshd.execute_set_ipv6_command(dst, multi_group_ip)

            self.set_ssh_connect_way(src)
            self.sshd.execute_set_route_command(src, multi_group_ip)

    # 廢棄代碼
    def old_ask_host_to_send_packets(self, commodities_name_list):
        
        with concurrent.futures.ThreadPoolExecutor() as executor:
            futures = []
            for name in commodities_name_list:
                src = self.group_db.get_src(name)
                dsts = self.group_db.get_dsts(name)
                src_ip = self.topo.get_host_single_ipv6(src)
                group_multi_ip = self.group_db.get_ipv6(name)
                dport = self.group_db.get_dst_commodity_port(name)
                bw = self.group_db.get_total_bandwidth(name)
                bw_list = self.group_db.get_bandwidth_list(name)
                fl_p_dict = self.group_db.get_fl_port_dict(name)
                time = 5

                self.set_ssh_connect_way(src)
                for dst in dsts:
                    self.set_ssh_connect_way(dst)

                # 更改 client iptable nfqueue， dport -> flabel:dport
                output = self.sshd.execute_update_table_command(
                        hostname=src,
                        dst_ip=group_multi_ip,
                        port=dport
                        # weights=bw_list
                    )
                print(f"update_table_output:{output}, dport:{dport}")

                for dst in dsts:
                    # 更改 nftable，新增 dport -> nfqueue 2 規則
                    output = self.sshd.execute_iperf_nftable_add_rule_command(
                        hostname=dst,
                        port=dport
                    )

                    print(f"nftable output in {dst}: {output}")

                    # 更改 server nfqueue table，新增 multi ip -> fl -> port
                    output = self.sshd.execute_send_mapping_to_server_command(
                        hostname=dst,
                        dst_ip=group_multi_ip,
                        fl_p_dict=fl_p_dict
                    )
                    print(f"update_server:{dst}_table_output:{output}, dport:{dport}")

                # 執行多個 iperf server
                for port in self.group_db.get_tree_ports_list(name):
                    self.sshd.execute_iperf_server_command(dsts, group_multi_ip, port, time)
                
                # res = self.sshd.execute_tcpdump_and_get_csv_command(dsts, group_multi_ip, dport, time)

                # self.sshd.execute_iperf_client_command(
                #     hostname=src,
                #     dst_ip=group_multi_ip,
                #     bw=bw,
                #     port=5001,
                #     time=time
                # )

                for group in self.group_db.get_commodity_group_list(name):
                    flabel = group.get_flabel()
                    sport = group.get_sport()
                    bw = group.get_bandwidth()

                    self.sshd.execute_iperf_client_command(
                        hostname=src,
                        dst_ip=group_multi_ip,
                        bw=bw,
                        port=sport,
                        time=time
                    )
    
    def ask_host_to_send_packet_by_one_iperf(self, commodities_name_list):
        """
        負責要求 host 傳送 iperf 封包，只用 1 個 iperf client 傳送，資料會在 nfqueue 中做分流
        主要負責
        1. 透過 commodity name 取得要傳送封包的 src, dsts, demand (throughput), iperf executed time
        2. 連接到 sshd 要求 src host 傳送封包
        """

        for name in commodities_name_list:
            src = self.group_db.get_src(name)
            dsts = self.group_db.get_dsts(name)
            src_ip = self.topo.get_host_single_ipv6(src)
            group_multi_ip = self.group_db.get_ipv6(name)
            dport = self.group_db.get_dst_commodity_port(name)
            bw = self.group_db.get_on_demand_bandwidth(name)
            bw_list = self.group_db.get_bandwidth_list(name)
            fl_p_dict = self.group_db.get_fl_port_dict(name)
            
            if self.eval_mode == "mine":
                time = 70
            else:
                time = 200

            # 設定連線方式
            self.set_ssh_connect_way(src)
            
            output = self.sshd.execute_update_table_of_one_iperf_command(
                        hostname=src,
                        dst_ip=group_multi_ip,
                        port=dport,
                        weights=bw_list
                    )
            
            # 執行 dsts 的 iperf server   
            # 

            DEBUG_DIR = "simulation_result/debug"
            os.makedirs(DEBUG_DIR, exist_ok=True)
            iperf_path = os.path.join(DEBUG_DIR, "iperf_cmd.txt")

        
            

            server_log = {
                "fn": "execute_iperf_server_command",
                "dsts": dsts,
                "group_multi_ip": group_multi_ip,
                "dport": dport,
                "time": time,
            }

            client_log = {
                "fn": "execute_iperf_client_command",
                "hostname": src,
                "dst_ip": group_multi_ip,
                "bw": bw,
                "port": dport,   # 你現在改成 dport
                "time": time,
            }

            with open(iperf_path, "a", encoding="utf-8") as f:
                f.write(json.dumps(server_log, ensure_ascii=False) + "\n")
                f.write(json.dumps(client_log, ensure_ascii=False) + "\n")


            self.sshd.execute_iperf_server_command(dsts, group_multi_ip, dport, time)

            self.sshd.execute_iperf_client_command(
                    hostname=src,
                    dst_ip=group_multi_ip,
                    bw=bw,
                    port=5001,
                    # port=dport,
                    time=time
                )




    def ask_host_to_send_packets(self, commodities_name_list):
        
        for name in commodities_name_list:
            src = self.group_db.get_src(name)
            dsts = self.group_db.get_dsts(name)
            src_ip = self.topo.get_host_single_ipv6(src)
            group_multi_ip = self.group_db.get_ipv6(name)
            dport = self.group_db.get_dst_commodity_port(name)
            bw = self.group_db.get_total_bandwidth(name)
            bw_list = self.group_db.get_bandwidth_list(name)
            fl_p_dict = self.group_db.get_fl_port_dict(name)
            time = 60

            # 設定連線方式
            self.set_ssh_connect_way(src)
            for dst in dsts:
                self.set_ssh_connect_way(dst)

            # 更新 client iptable（來源端）
            output = self.sshd.execute_update_table_command(
                hostname=src,
                dst_ip=group_multi_ip,
                port=dport
            )
            print(f"update_table_output:{output}, dport:{dport}")

            # 更新 server nftables + nfqueue mapping
            for dst in dsts:
                output = self.sshd.execute_iperf_nftable_add_rule_command(
                    hostname=dst,
                    port=dport
                )
                print(f"nftable output in {dst}: {output}")

                output = self.sshd.execute_send_mapping_to_server_command(
                    hostname=dst,
                    dst_ip=group_multi_ip,
                    fl_p_dict=fl_p_dict
                )
                print(f"update_server:{dst}_table_output:{output}, dport:{dport}")

            # 啟動 iperf server（每個 port）
            for port in self.group_db.get_tree_ports_list(name):
                self.sshd.execute_iperf_server_command(dsts, group_multi_ip, port, time+60)

            # ❗最終：並行啟動所有 iperf client
            client_groups = self.group_db.get_commodity_group_list(name)

            for group in client_groups:
                flabel = group.get_flabel()
                sport = group.get_sport()
                bw = group.get_bandwidth()

                self.sshd.execute_iperf_client_command(
                    hostname=src,
                    dst_ip=group_multi_ip,
                    bw=bw,
                    port=sport,
                    time=time
                )

            # with concurrent.futures.ThreadPoolExecutor() as executor:
            #     futures = []
            #     for group in client_groups:
            #         flabel = group.get_flabel()
            #         sport = group.get_sport()
            #         bw = group.get_bandwidth()

            #         futures.append(
            #             executor.submit(
            #                 self.sshd.execute_iperf_client_command,
            #                 hostname=src,
            #                 dst_ip=group_multi_ip,
            #                 bw=bw,
            #                 port=sport,
            #                 time=time
            #             )
            #         )

                # 等待全部 client 執行完畢（可選）
                # concurrent.futures.wait(futures)




    def send_flowMod_to_switch(
        self,
        datapath,
        inport,
        group_id,
        src_ip=None,
        multi_ip=None,
        multi_flabel_val=None,
        multi_flabel_mask=None,
        match_flabel: bool = True,
    ):
    
    # 新增 flow rule 到 switch 的 flow table
    # match_flabel:
    #   - True  : flow 會 match ipv6_flabel=(val,mask)（適合 tree-specific / fan-out 規則）
    #   - False : flow 不 match flabel（適合 SELECT 分流點，讓 flabel 的變化進 hash）
    
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        match_fields = {
            "in_port": inport,
            "eth_type": ether_types.ETH_TYPE_IPV6
        }

        if src_ip is not None:
            match_fields["ipv6_src"] = src_ip

        if multi_ip is not None:
            match_fields["ipv6_dst"] = multi_ip

        if match_flabel and multi_flabel_val is not None and multi_flabel_mask is not None:
            match_fields["ipv6_flabel"] = (multi_flabel_val, multi_flabel_mask)

        match = parser.OFPMatch(**match_fields)
        actions = [parser.OFPActionGroup(group_id)]
        self.add_flow(datapath, self.priority, match, actions)
    
    

    def send_group_multicast_method(self, datapath, port_weight_list, group_id, tree_idx=None):

        ofp = datapath.ofproto
        parser = datapath.ofproto_parser

        buckets = []
        bucket_id = 0

        for port, weight in port_weight_list:
            actions = []

            # ALL group 也補寫一次 tree id
            if tree_idx is not None:
                mark_action = self._build_set_tree_prefix_action(parser, tree_idx)
                actions.append(mark_action)

            actions.append(parser.OFPActionOutput(port))

            bucket = parser.OFPBucket(
                actions=actions,
                bucket_id=bucket_id,
            )
            buckets.append(bucket)
            bucket_id += 1

        req = parser.OFPGroupMod(
            datapath=datapath,
            command=ofp.OFPGC_ADD,
            type_=ofp.OFPGT_ALL,
            group_id=group_id,
            buckets=buckets
        )

        datapath.send_msg(req)


    def send_group_ecmp_method(self, datapath, out_ports, group_id, command=None):
        """
        ECMP baseline 專用 SELECT group。
        - 不使用 ipv6_flabel tree marking
        - bucket 權重全部設為 1
        - 用 SELECT group 做一般 ECMP-like 分流
        """
        DEBUG_DIR = "simulation_result/debug"
        os.makedirs(DEBUG_DIR, exist_ok=True)
        ecmp_group_path = os.path.join(DEBUG_DIR, "ecmp_group_cmd.txt")

        ofp = datapath.ofproto
        parser = datapath.ofproto_parser

        if command is None:
            command = ofp.OFPGC_ADD

        # 合併重複 port，避免同一個 output port 出現多個 bucket
        unique_ports = []
        for p in out_ports:
            if p is None:
                continue
            if p not in unique_ports:
                unique_ports.append(p)

        if not unique_ports:
            self.logger.warning(f"[ECMP] empty out_ports for group_id={group_id}")
            return

        buckets = []
        bucket_id = 0

        for port in unique_ports:
            actions = [parser.OFPActionOutput(port)]

            # OpenFlow 1.5 / Ryu 的 weight 要放在 bucket properties 裡
            properties = [
                parser.OFPGroupBucketPropWeight(
                    type_=ofp.OFPGBPT_WEIGHT,
                    weight=1
                )
            ]

            bucket = parser.OFPBucket(
                actions=actions,
                bucket_id=bucket_id,
                properties=properties
            )

            buckets.append(bucket)
            bucket_id += 1

        # 先用 SELECT group。hash field 下面再說。
        req = parser.OFPGroupMod(
            datapath=datapath,
            command=command,
            type_=ofp.OFPGT_SELECT,
            group_id=group_id,
            buckets=buckets
        )

        with open(ecmp_group_path, "a", encoding="utf-8") as f:
            f.write(
                f"[ECMP GROUP] dpid={datapath.id}, group_id={group_id}, "
                f"ports={unique_ports}, req={req}\n"
            )

        self.logger.info(
            f"[ECMP] install SELECT group dpid={datapath.id}, "
            f"group_id={group_id}, ports={unique_ports}"
        )

        datapath.send_msg(req)
    

    def send_group_selection_method(self, datapath, port_weight_list, group_id, command=None):
    # """
    # 負責新增 group rule 到 switch 的 group table
    # 1. 新增 multipath group rule (group table type = SELECT)
    # 2. selection method = 'hash'，hash 欄位使用 ipv6_flabel
    # 3. bucket weight 由 port_weight_list 指定
    # """

        
        DEBUG_DIR = "simulation_result/debug"
        os.makedirs(DEBUG_DIR, exist_ok=True)
        group_path = os.path.join(DEBUG_DIR, "group_cmd.txt")
        
        ofp = datapath.ofproto
        parser = datapath.ofproto_parser

        if command is None:
            command = ofp.OFPGC_ADD

        # --- 保護：合併重複 port（避免同一 port 出現多個 bucket） ---
        merged = {}
        for port, weight in port_weight_list:
            if port is None:
                continue
            try:
                w = int(weight)
            except Exception:
                # 例如 weight=3.0
                w = int(float(weight))

            if w <= 0:
                w = 1

            merged[port] = merged.get(port, 0) + w

        # merged -> list，保持 deterministic（方便 debug）
        port_weight_list = [(p, merged[p]) for p in sorted(merged.keys())]

        # --- 保護：至少要有一個 bucket ---
        if len(port_weight_list) == 0:
            self.logger.warning(f"[send_group_selection_method] empty bucket list (group_id={group_id})")
            return

        buckets = []
        bucket_id = 0

        selection_method = "hash"
        selection_method_param = 0

        for port, weight in port_weight_list:
            # weight 必須是 >0 的 int
            if weight <= 0:
                weight = 1

            actions = [parser.OFPActionOutput(port)]
            properties = [parser.OFPGroupBucketPropWeight(type_=ofp.OFPGBPT_WEIGHT, weight=weight)]
            bucket = parser.OFPBucket(
                actions=actions,
                bucket_id=bucket_id,
                properties=properties
            )
            buckets.append(bucket)
            bucket_id += 1

        # --- group properties：selection method hash + field=ipv6_flabel ---
        property = sm_parser.OFPGroupPropExperimenter(
            type_=ofp.OFPGPT_EXPERIMENTER,
            selection_method=selection_method,
            selection_method_param=selection_method_param,
            ipv6_flabel=sm_parser.OFP_GROUP_PROP_FIELD_MATCH_ALL_IPV6_FLABEL
        )
        properties = [property]

        # --- debug log：你可以直接對照 dump-groups ---
        self.logger.info(
            f"[send_group_selection_method] dpid={datapath.id} group_id={group_id} "
            f"buckets={[(p,w) for (p,w) in port_weight_list]} method={selection_method} field=ipv6_flabel"
        )

        req = parser.OFPGroupMod(
            datapath=datapath,
            # command=ofp.OFPGC_ADD,
            command=command,
            type_=ofp.OFPGT_SELECT,
            group_id=group_id,
            buckets=buckets,
            properties=properties
        )

        with open(group_path, "a", encoding="utf-8") as f:
            f.write(f"group: {actions}\n")
            f.write(f"request: {req}\n")


        datapath.send_msg(req)

    def assign_commodities_to_db(self, commodities) -> List:
        
        """
        負責將 commodity 的計算結果 (計算的資料從 App 取得)，存入 MultiGroup_db.py 中
        存入資料:
        1. src
        2. dsts
        3. 每個 commodity 的 多棵 spanning tree
        4. demand 
        """

        parser = cm_parser()
        names, commodities_dict = parser.parser(commodities)



        self.logger.info(f"Start writting commodities to database in RYU")


        



        for name in names:
            src = parser.parse_src(name, commodities_dict)
            dsts = parser.parse_dsts(name, commodities_dict)
            paths = parser.parse_paths(name, commodities_dict)
            bw = parser.parse_demand(name, commodities_dict)
            self.group_db.set_commodities(
                commodtiy_name=name,
                src=src,
                dsts=dsts,
                paths=paths,
                bw=bw
            )


            

            DEBUG_DIR = "simulation_result/debug"
            os.makedirs(DEBUG_DIR, exist_ok=True)
            pretty_path = os.path.join(DEBUG_DIR, "db_after_greedy_pretty.txt")

            info = self.group_db.get_commodity_info(name)
            com = self.group_db.get_commodity(name)

            # total_demand：用 DB 裡 commodity 的 total bandwidth（最準）
            try:
                total_demand = com.get_total_bandwidth()
            except Exception:
                # fallback：用 info 或 None
                total_demand = info.get("total_demand", info.get("bw", None))

            # paths：每棵 tree 變成一個 dict，key 用 "u-v"（跟你圖一致）
            paths_list = []
            for g in com.get_group_list():
                p = {f"{u}-{v}": bw for (u, v), bw in g.get_path().items()}
                paths_list.append(p)

            pretty_obj = {
                "name": name,
                "source": com.get_src() if hasattr(com, "get_src") else info.get("src"),
                "destinations": com.get_dsts() if hasattr(com, "get_dsts") else info.get("dsts"),
                "total_demand": total_demand,
                "paths": paths_list,
            }

            # 每個 commodity 一行（append）
            with open(pretty_path, "a", encoding="utf-8") as f:
                f.write(f"commodity: {pretty_obj}\n")

        
            




        return names
            
    def record_data_to_json(self, commodity, multi_ip, src, dsts, multi_flabel_val, multi_flabel_mask, tree_bandwidth):
        """
        組織資料並記錄到 JSON 檔案。
        """
        # 組織要儲存的資料
        data = {
            "commodity": commodity,
            "multi_ip": multi_ip,
            "src": src,
            "dsts": dsts,
            "multi_flabel_val": f"{multi_flabel_val:05x}",
            "multi_flabel_mask": f"{multi_flabel_mask:05x}",
            "tree_bandwidth": tree_bandwidth
        }
        
        # 呼叫函式儲存資料
        append_to_json(self.file_name, data)
    
    def start_wsgi(self, **kwargs):
        print("Initializing WSGI service...")
        wsgi = kwargs.get('wsgi')
        if wsgi:
            print("WSGI object loaded successfully.")
            wsgi.register(TopologyRestController, {
                'topology_data': self.topo,
                'multiGroup_data': self.group_db,
                'controller': self
                })
            print("TopologyController registered.")
        else:
            print("Error: WSGIApplication is not loaded.")
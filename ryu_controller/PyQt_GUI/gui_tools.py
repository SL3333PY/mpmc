import json
import re
import subprocess, random
from typing import Dict, Tuple, List, Set
from ryu_controller.algorithm.greedy import myAlgorithm


# EVAL_MODE = "ecmp"
# EVAL_MODE = "mine"
EVAL_MODE = "edst"



import networkx as nx


def _is_switch_switch_edge(u, v):
    return (not str(u).startswith("h")) and (not str(v).startswith("h"))

def _build_weighted_graph_from_links(links, removed_edges=None, penalty_edges=None, penalty_value=1000.0):
    """
    links: {"h3-2": bw, "2-5": bw, ...}
    removed_edges: set of frozenset({u,v})，這些 edge 直接不放進 graph
    penalty_edges: set of frozenset({u,v})，這些 edge 成本提高，但仍可用

    EDST 主要會移除上一棵 tree 用過的 switch-switch edges。
    host-switch edges 不移除，因為 access link 通常不可避免。
    """
    removed_edges = removed_edges or set()
    penalty_edges = penalty_edges or set()

    G = nx.Graph()

    for link in links.keys():
        u, v = link.rsplit("-", 1)

        if u == v:
            continue

        ekey = frozenset([u, v])

        if ekey in removed_edges:
            continue

        weight = 1.0
        if ekey in penalty_edges:
            weight += penalty_value

        G.add_edge(u, v, weight=weight)

    return G

def _build_steiner_tree_by_shortest_path_union(G, src, dsts):
    """
    用 shortest-path union 近似 Steiner tree。
    回傳 tree_edges: list[(u,v)]，方向從 src 往 dst。
    """
    tree_edges = []
    seen_edges = set()

    for dst in dsts:
        try:
            path = nx.shortest_path(G, source=src, target=dst, weight="weight")
        except nx.NetworkXNoPath:
            return None

        for i in range(len(path) - 1):
            u, v = path[i], path[i + 1]
            ekey = frozenset([u, v])

            if ekey not in seen_edges:
                seen_edges.add(ekey)
                tree_edges.append((u, v))

    return tree_edges

def _get_switch_switch_edge_keys(tree_edges):
    used = set()

    for u, v in tree_edges:
        if _is_switch_switch_edge(u, v):
            used.add(frozenset([u, v]))

    return used

def _tree_edges_to_edge_bw_dict(tree_edges, bw):
    return {
        f"{u}-{v}": float(bw)
        for u, v in tree_edges
    }

def run_edst_algorithm(nodes, links, multicast_coms, tree_num=3):
    """
    EDST baseline:
    對每個 multicast commodity 建立多棵盡量 edge-disjoint 的 multicast trees。

    策略：
    1. 第 1 棵 tree：在原 graph 上用 shortest-path union 建 tree
    2. 後續 tree：移除前面 tree 用過的 switch-switch edges，再建下一棵
    3. 如果完全 edge-disjoint 找不到，就停止
    4. demand 平均分給找到的 trees
    """
    result = {}

    for c in multicast_coms:
        name = c["name"]
        src = c["source"]
        dsts = c["destinations"]
        demand = float(c["demand"])

        removed_edges = set()
        candidate_trees = []

        for t in range(tree_num):
            G = _build_weighted_graph_from_links(
                links,
                removed_edges=removed_edges
            )

            tree_edges = _build_steiner_tree_by_shortest_path_union(
                G,
                src,
                dsts
            )

            if not tree_edges:
                break

            # 避免產生完全相同 tree
            tree_key = tuple(tree_edges)
            if any(tuple(existing) == tree_key for existing in candidate_trees):
                break

            candidate_trees.append(tree_edges)

            # 只移除 switch-switch edges，host access edges 不移除
            removed_edges.update(_get_switch_switch_edge_keys(tree_edges))

        if not candidate_trees:
            result[name] = []
            continue

        share = demand / len(candidate_trees)

        result[name] = [
            _tree_edges_to_edge_bw_dict(tree_edges, share)
            for tree_edges in candidate_trees
        ]

    return multicast_coms, result

def _build_undirected_graph_from_links(links):
    """
    links: {"h1-1": bw, "1-h1": bw, ...}
    建成無向圖，所有 edge weight=1，用來找 equal-cost shortest paths。
    """
    G = nx.Graph()

    for link in links.keys():
        u, v = link.rsplit("-", 1)
        if u == v:
            continue
        G.add_edge(u, v, weight=1)

    return G


def run_ecmp_algorithm(nodes, links, multicast_coms):
    """
    textbook-like ECMP baseline:
    1. multicast commodity 拆成多條 unicast commodity
    2. 對每條 unicast 找所有 shortest paths
    3. 每條 path 都放進 result，讓 controller 後面用 SELECT group 做 hash
    """
    unicast_coms = split_multicast_to_unicast(multicast_coms)
    G = _build_undirected_graph_from_links(links)

    result = {}

    for c in unicast_coms:
        src = c["source"]
        dst = c["destinations"][0]
        demand = float(c["demand"])

        try:
            paths = list(nx.all_shortest_paths(G, source=src, target=dst, weight="weight"))
        except nx.NetworkXNoPath:
            result[c["name"]] = []
            continue

        # 每條 unicast flow 對 ECMP 來說是「候選 path」
        # 注意：每條 path 的 bw 可以先放 demand，因為 ECMP forwarding 不是同時保證每條都送 demand，
        # 只是表示這些是候選路徑；真正流量會由 hash 選其中一路。
        result[c["name"]] = [
            _path_to_edge_bw_dict(path, demand)
            for path in paths
        ]

    return unicast_coms, result


# def run_algorithm(nodes, links, coms):
#     if EVAL_MODE == "ecmp":
#         # 回傳拆完後的 unicast_coms 和 result
#         return run_ecmp_algorithm(nodes, links, coms)

#     algorithm = myAlgorithm(nodes, links, coms)
#     res = algorithm.run(3, 3)
#     return coms, res

def run_algorithm(nodes, links, coms):
    if EVAL_MODE == "ecmp":
        return run_ecmp_algorithm(nodes, links, coms)

    if EVAL_MODE == "edst":
        return run_edst_algorithm(nodes, links, coms, tree_num=3)

    if EVAL_MODE == "mine":
        algorithm = myAlgorithm(nodes, links, coms)
        res = algorithm.run(3, 3)
        return coms, res

    raise ValueError(f"Unknown EVAL_MODE: {EVAL_MODE}")


def get_bandwidth(links):
    
    capacities = {}

    for link in links.keys():
        a, b = link.rsplit("-", 1)  # 源设备
        capacity = 0
        if a.startswith("h") or b.startswith("h"):
            capacity = 50
            
        else:
            capacity = 20
        capacities[f"{a}-{b}"] = capacities.get(f"{a}-{b}", capacity)
    return capacities

# def get_commodity(nodes, num, start=1):

#     commodities = []
#     h_nodes = [n for n in nodes if n.startswith('h')]
#     if 'hffff' in h_nodes:
#         h_nodes.remove('hffff')

#     for i in range(start, start + num):
        
#         commodity_name = f"commodity{i}"

#         if not h_nodes:
#             break

#         src = random.choice(h_nodes)
#         possible_dsts = [node for node in h_nodes if node != src]
#         dst_cnt = random.randint(1, 3)
#         chosen_dst = random.sample(possible_dsts, min(dst_cnt, len(possible_dsts)))

#         demand_val = random.randint(10, 20)

#         commodity_data = {
#             "name": commodity_name,
#             "source": src,
#             "destinations": chosen_dst,
#             "demand": demand_val
#         }

#         commodities.append(commodity_data)
    
#     return commodities

def get_commodity(nodes, num, start=1):
    commodities = [
        {
            "name": "commodity1",
            "source": "h3",
            "destinations": ["h8", "h7"],
            "demand": 17
        },
        {
            "name": "commodity2",
            "source": "h2",
            "destinations": ["h5", "h3"],
            # "demand": 11
            "demand": 16
            # "demand": 30
        },
        {
            "name": "commodity3",
            "source": "h2",
            "destinations": ["h5", "h1"],
            # "demand": 10
            "demand": 16
            # "demand": 30
        },
        {
            "name": "commodity4",
            "source": "h3",
            "destinations": ["h2"],
            # "demand": 17
            "demand": 9
            # "demand": 30
        }
    ]
#     commodities = [
#     {
#         "name": "commodity1",
#         "source": "h3",
#         "destinations": ["h5", "h7"],
#         "demand": 20
#     },
#     {
#         "name": "commodity2",
#         "source": "h1",
#         "destinations": ["h5", "h7"],
#         "demand": 20
#     },
#     {
#         "name": "commodity3",
#         "source": "h5",
#         "destinations": ["h4", "h7"],
#         "demand": 20
#     },
#     {
#         "name": "commodity4",
#         "source": "h7",
#         "destinations": ["h5", "h8"],
#         "demand": 20
#     }
# ]

    return commodities
def split_multicast_to_unicast(commodities):
    """
    ECMP baseline:
    將 multicast commodity src -> [dst1, dst2, ...]
    拆成多條 unicast commodity src -> dst。
    """
    unicast = []

    for c in commodities:
        src = c["source"]
        demand = c["demand"]

        for dst in c["destinations"]:
            unicast.append({
                "name": f'{c["name"]}_to_{dst}',
                "source": src,
                "destinations": [dst],
                "demand": demand
            })

    return unicast


def _build_graph_from_links(links):
    """
    links: {"h3-2": bw, "2-h3": bw, ...}
    建成無向圖，所有 edge weight=1，用來找 equal-cost shortest paths。
    """
    G = nx.Graph()

    for link in links.keys():
        u, v = link.rsplit("-", 1)
        if u == v:
            continue
        G.add_edge(u, v, weight=1)

    return G


def _path_to_edge_bw_dict(path, demand):
    """
    ["h3", "2", "5", "4", "h8"]
    -> {"h3-2": demand, "2-5": demand, ...}
    """
    return {
        f"{path[i]}-{path[i+1]}": float(demand)
        for i in range(len(path) - 1)
    }


def run_ecmp_algorithm(nodes, links, multicast_coms):
    """
    一般 ECMP baseline:
    1. multicast commodity 拆成 unicast commodities
    2. 每條 unicast 找所有 equal-cost shortest paths
    3. 回傳格式維持 result[name] = [path1, path2, ...]
    """
    unicast_coms = split_multicast_to_unicast(multicast_coms)
    G = _build_graph_from_links(links)

    result = {}

    for c in unicast_coms:
        src = c["source"]
        dst = c["destinations"][0]
        demand = c["demand"]

        try:
            paths = list(nx.all_shortest_paths(
                G,
                source=src,
                target=dst,
                weight="weight"
            ))
        except nx.NetworkXNoPath:
            result[c["name"]] = []
            continue

        result[c["name"]] = [
            _path_to_edge_bw_dict(path, demand)
            for path in paths
        ]

    return unicast_coms, result


# def run_algorithm(nodes, links, coms) -> Dict[str, Dict[Tuple[str, str], float]]:
    
#     # Nodes, Links, Capacities, Commodities
#     algorithm = myAlgorithm(nodes, links, coms)
#     res = algorithm.run(3, 3)

#     return res


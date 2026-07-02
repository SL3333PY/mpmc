import os
import re
from pathlib import Path

import matplotlib.pyplot as plt


LOG_DIR = Path("/home/canlab/mpmc/simulation_result/log/ALL")
OUT_DIR = LOG_DIR / "plots"
OUT_DIR.mkdir(parents=True, exist_ok=True)

MAX_TIME = 130.0
START_TIME = 5.0
REWEIGHT_TIMES = [30, 45]
REROUTE_TIMES = [65]
# REWEIGHT_TIMES = [20, 35]
# REROUTE_TIMES = [55]

METHODS = ["ECMP", "EDST", "MINE"]

FLOWS = [
    "commodity1_to_h7",
    "commodity1_to_h8",
    "commodity4_to_h2",
]

# 若你想畫 lost 數量，改成 "lost_count"
# 若你想畫 lost 百分比，維持 "lost_pct"
LOST_MODE = "lost_pct"


def bandwidth_to_mbps(value: float, unit: str) -> float:
    """
    Convert iperf bandwidth field to Mbps.
    Common units:
        Kbits/sec, Mbits/sec, Gbits/sec
    """
    unit = unit.lower()

    if unit.startswith("kbits"):
        return value / 1000.0
    if unit.startswith("mbits"):
        return value
    if unit.startswith("gbits"):
        return value * 1000.0

    return value


def parse_iperf_log(path: Path):
    """
    Parse iperf2 server log.

    Return records:
        time, throughput, jitter, lost_count, lost_pct, latency_avg, out_of_order
    """

    records = []
    record_by_interval = {}

    main_pattern = re.compile(
        r"\[\s*\d+\]\s+"
        r"(?P<t0>\d+(?:\.\d+)?)-(?P<t1>\d+(?:\.\d+)?)\s+sec\s+"
        r"(?P<transfer>\d+(?:\.\d+)?)\s+(?P<transfer_unit>[KMG]Bytes)\s+"
        r"(?P<bw>\d+(?:\.\d+)?)\s+(?P<bw_unit>[KMG]bits/sec)\s+"
        r"(?P<jitter>\d+(?:\.\d+)?)\s+ms\s+"
        r"(?P<lost>\d+)/(?P<total>\d+)\s+\((?P<lost_pct>[\d.]+)%\)\s+"
        r"(?P<lat_avg>\d+(?:\.\d+)?)/(?P<lat_min>\d+(?:\.\d+)?)/(?P<lat_max>\d+(?:\.\d+)?)/(?P<lat_std>\d+(?:\.\d+)?)\s+ms"
    )

    ooo_pattern = re.compile(
        r"\[\s*\d+\]\s+"
        r"(?P<t0>\d+(?:\.\d+)?)-(?P<t1>\d+(?:\.\d+)?)\s+sec\s+"
        r"(?P<ooo>\d+)\s+datagrams received out-of-order"
    )

    with path.open("r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            # 先處理主要每秒資料
            m = main_pattern.search(line)
            if m:
                t0 = float(m.group("t0"))
                t1 = float(m.group("t1"))

                # 跳過 summary line，例如 0.00-135.00 sec
                if t1 - t0 > 2.0:
                    continue

                if t0 >= MAX_TIME:
                    continue

                time_mid = (t0 + t1) / 2.0

                bw = bandwidth_to_mbps(
                    float(m.group("bw")),
                    m.group("bw_unit")
                )

                lost = int(m.group("lost"))
                total = int(m.group("total"))
                lost_pct = float(m.group("lost_pct"))

                rec = {
                    "time": time_mid,
                    "throughput": bw,
                    "jitter": float(m.group("jitter")),
                    "lost_count": lost,
                    "total_count": total,
                    "lost_pct": lost_pct,
                    "latency_avg": float(m.group("lat_avg")),
                    "out_of_order": 0,
                }

                key = (round(t0, 2), round(t1, 2))
                records.append(rec)
                record_by_interval[key] = rec
                continue

            # 再處理 out-of-order 行
            m = ooo_pattern.search(line)
            if m:
                t0 = float(m.group("t0"))
                t1 = float(m.group("t1"))

                if t1 - t0 > 2.0:
                    continue

                if t0 >= MAX_TIME:
                    continue

                key = (round(t0, 2), round(t1, 2))
                ooo = int(m.group("ooo"))

                if key in record_by_interval:
                    record_by_interval[key]["out_of_order"] = ooo
                else:
                    # 少數情況 out-of-order 行先出現，先補一筆空 record
                    time_mid = (t0 + t1) / 2.0
                    rec = {
                        "time": time_mid,
                        "throughput": None,
                        "jitter": None,
                        "lost_count": None,
                        "total_count": None,
                        "lost_pct": None,
                        "latency_avg": None,
                        "out_of_order": ooo,
                    }
                    records.append(rec)
                    record_by_interval[key] = rec

    # 避免 None 造成 matplotlib 畫圖錯誤
    records = [
        r for r in records
        if r["throughput"] is not None
    ]

    return records


def load_all_logs():
    """
    Return:
        data[flow][method] = records
    """
    data = {}

    for flow in FLOWS:
        data[flow] = {}

        for method in METHODS:
            filename = f"{method}_{flow}.log"
            path = LOG_DIR / filename

            if not path.exists():
                print(f"[WARN] missing file: {path}")
                data[flow][method] = []
                continue

            records = parse_iperf_log(path)
            data[flow][method] = records

            print(f"[OK] {filename}: {len(records)} records")

    return data


def plot_one_host_metric(data, flow, metric, ylabel, title_suffix, output_name):
    plt.figure(figsize=(12, 5))

    for method in METHODS:
        records = data[flow].get(method, [])
        if not records:
            continue

        if metric == "latency_avg":
            points = [
                (r["time"], r[metric])
                for r in records
                if r.get(metric) is not None and r[metric] > 0
            ]
        else:
            points = [
                (r["time"], r[metric])
                for r in records
                if r.get(metric) is not None
            ]

        x = [p[0] for p in points]
        y = [p[1] for p in points]

        if not x:
            continue

        plt.plot(x, y, label=method, linewidth=1.6)

    plt.xlim(START_TIME, MAX_TIME)
    plt.xticks([START_TIME, 20, 40, 60, 80, 100, 120])

    # 垂直線
    for rt in REWEIGHT_TIMES:
        plt.axvline(
            x=rt,
            color="tab:blue",
            linestyle="--",
            linewidth=1.4,
            alpha=0.8
        )

    for rt in REROUTE_TIMES:
        plt.axvline(
            x=rt,
            color="tab:red",
            linestyle=":",
            linewidth=2.0,
            alpha=0.9
        )

    # 底部箭頭標示
    plt.annotate(
        "Reweight 1",
        xy=(30, 0.02),   # 箭頭指向 X 軸附近
        xycoords=('data', 'axes fraction'),
        xytext=(30, -0.10),   # 文字放到 X 軸下面
        textcoords=('data', 'axes fraction'),
        arrowprops=dict(arrowstyle="->", color="tab:blue", lw=1.5),
        color="tab:blue",
        fontsize=10,
        ha="center",
        va="top",
        annotation_clip=False
    )

    plt.annotate(
        "Reweight 2",
        xy=(45, 0.02),
        xycoords=('data', 'axes fraction'),
        xytext=(45, -0.10),
        textcoords=('data', 'axes fraction'),
        arrowprops=dict(arrowstyle="->", color="tab:blue", lw=1.5),
        color="tab:blue",
        fontsize=10,
        ha="center",
        va="top",
        annotation_clip=False
    )

    plt.annotate(
        "Reroute",
        xy=(65, 0.02),
        xycoords=('data', 'axes fraction'),
        xytext=(67, -0.10),
        textcoords=('data', 'axes fraction'),
        arrowprops=dict(arrowstyle="->", color="tab:red", lw=1.8),
        color="tab:red",
        fontsize=10,
        ha="center",
        va="top",
        annotation_clip=False
    )
    plt.xlabel("Time (s)")
    plt.ylabel(ylabel)
    if metric == "latency_avg":
        plt.yscale("log")
        plt.grid(True, which="both", linestyle="--", alpha=0.4)
    else:
        plt.grid(True, linestyle="--", alpha=0.4)

    plt.title(f"{flow} - {title_suffix}")
    # plt.grid(True, linestyle="--", alpha=0.4)
    plt.legend()
    # plt.figtext(
    #     0.5, -0.02,
    #     "Blue dashed vertical lines: reweighting events; red dotted vertical line: rerouting event.",
    #     ha="center",
    #     fontsize=9
    # )
    plt.tight_layout()
    # plt.legend(loc="center left", bbox_to_anchor=(1.02, 0.5))
    # plt.tight_layout()
    # out_path = OUT_DIR / output_name
    # plt.savefig(out_path, dpi=300, bbox_inches="tight")

    out_path = OUT_DIR / output_name
    plt.savefig(out_path, dpi=300)
    # plt.savefig(out_path, dpi=300, bbox_inches="tight")
    plt.close()

    print(f"[SAVE] {out_path}")


def parse_total_throughput_log(path: Path):
    """
    Parse total throughput log.

    支援兩種格式：

    1) Simple format:
        0.00 90.300

    2) CSV-like format:
        time_start-time_end sec,total_Mbits/sec,...
        0.00-1.00,74.610,...

    Return:
        records = [{"time": float, "total_throughput": float}, ...]
    """

    records = []

    simple_pattern = re.compile(
        r"^\s*(?P<t>\d+(?:\.\d+)?)\s+"
        r"(?P<total>\d+(?:\.\d+)?)\s*$"
    )

    csv_pattern = re.compile(
        r"^\s*(?P<t0>\d+(?:\.\d+)?)-(?P<t1>\d+(?:\.\d+)?),"
        r"(?P<total>\d+(?:\.\d+)?)"
    )

    with path.open("r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            line = line.strip()

            if not line or line.startswith("#"):
                continue

            if "time_start-time_end" in line:
                continue

            m = simple_pattern.search(line)
            if m:
                t = float(m.group("t"))
                if t > MAX_TIME:
                    continue

                records.append({
                    "time": t,
                    "total_throughput": float(m.group("total")),
                })
                continue

            m = csv_pattern.search(line)
            if m:
                t0 = float(m.group("t0"))
                if t0 > MAX_TIME:
                    continue

                records.append({
                    "time": t0,
                    "total_throughput": float(m.group("total")),
                })
                continue

    return records


def load_total_throughput_logs():
    """
    Return:
        data[method] = records

    預期檔名：
        ECMP_total_throughput.log
        EDST_total_throughput.log
        MINE_total_throughput.log
    """

    data = {}

    for method in METHODS:
        filename = f"{method}_total_throughput.log"
        path = LOG_DIR / filename

        if not path.exists():
            print(f"[WARN] missing total throughput file: {path}")
            data[method] = []
            continue

        records = parse_total_throughput_log(path)
        data[method] = records

        print(f"[OK] {filename}: {len(records)} records")

    return data


def plot_total_throughput_comparison(data):
    plt.figure(figsize=(12, 5))

    for method in METHODS:
        records = data.get(method, [])
        if not records:
            continue

        x = [r["time"] for r in records]
        y = [r["total_throughput"] for r in records]

        plt.plot(x, y, label=method, linewidth=1.8)

    plt.xlim(START_TIME, MAX_TIME)
    plt.xticks([START_TIME, 20, 40, 60, 80, 100, 120])

    for rt in REWEIGHT_TIMES:
        plt.axvline(
            x=rt,
            color="tab:blue",
            linestyle="--",
            linewidth=1.4,
            alpha=0.8
        )

    for rt in REROUTE_TIMES:
        plt.axvline(
            x=rt,
            color="tab:red",
            linestyle=":",
            linewidth=2.0,
            alpha=0.9
        )

    # 底部箭頭標示
    plt.annotate(
        "Reweight 1",
        xy=(30, 0.02),   # 箭頭指向 X 軸附近
        xycoords=('data', 'axes fraction'),
        xytext=(30, -0.10),   # 文字放到 X 軸下面
        textcoords=('data', 'axes fraction'),
        arrowprops=dict(arrowstyle="->", color="tab:blue", lw=1.5),
        color="tab:blue",
        fontsize=10,
        ha="center",
        va="top",
        annotation_clip=False
    )

    plt.annotate(
        "Reweight 2",
        xy=(45, 0.02),
        xycoords=('data', 'axes fraction'),
        xytext=(45, -0.10),
        textcoords=('data', 'axes fraction'),
        arrowprops=dict(arrowstyle="->", color="tab:blue", lw=1.5),
        color="tab:blue",
        fontsize=10,
        ha="center",
        va="top",
        annotation_clip=False
    )

    plt.annotate(
        "Reroute",
        xy=(65, 0.02),
        xycoords=('data', 'axes fraction'),
        xytext=(67, -0.10),
        textcoords=('data', 'axes fraction'),
        arrowprops=dict(arrowstyle="->", color="tab:red", lw=1.8),
        color="tab:red",
        fontsize=10,
        ha="center",
        va="top",
        annotation_clip=False
    )
    plt.xlabel("Time (s)")
    plt.ylabel("Total Throughput (Mbits/sec)")
    plt.title("Total Throughput Comparison")
    plt.grid(True, linestyle="--", alpha=0.4)
    # plt.legend()
    plt.legend(loc="center right")
    # plt.figtext(
    #     0.5, -0.02,
    #     "Blue dashed vertical lines: reweighting events; red dotted vertical line: rerouting event.",
    #     ha="center",
    #     fontsize=9
    # )
    plt.tight_layout()
    # plt.legend(loc="center left", bbox_to_anchor=(1.02, 0.5))
    # plt.tight_layout()
    # out_path = OUT_DIR / "total_throughput_comparison.png"
    # plt.savefig(out_path, dpi=300, bbox_inches="tight")

    out_path = OUT_DIR / "total_throughput_comparison.png"
    plt.savefig(out_path, dpi=300)
    # plt.savefig(out_path, dpi=300, bbox_inches="tight")
    plt.close()

    print(f"[SAVE] {out_path}")


def main():
    data = load_all_logs()

    metrics = [
        ("throughput", "Throughput (Mbits/sec)", "Throughput", "throughput"),
        ("jitter", "Jitter (ms)", "Jitter", "jitter"),
        (LOST_MODE, "Lost (%)" if LOST_MODE == "lost_pct" else "Lost packets", "Packet Loss", "lost"),
        ("latency_avg", "Latency avg (ms)", "Average Latency", "latency_avg"),
        ("out_of_order", "Out-of-order datagrams", "Out-of-order Packets", "out_of_order"),
    ]

    for flow in FLOWS:
        for metric, ylabel, title_suffix, filename_suffix in metrics:
            output_name = f"{flow}_{filename_suffix}.png"
            plot_one_host_metric(
                data=data,
                flow=flow,
                metric=metric,
                ylabel=ylabel,
                title_suffix=title_suffix,
                output_name=output_name
            )

    total_data = load_total_throughput_logs()
    plot_total_throughput_comparison(total_data)

    print("\nDone.")
    print(f"Figures saved to: {OUT_DIR}")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
import os
import sys
import numpy as np
from scapy.all import PcapReader, IP, TCP
from scipy.stats import pearsonr

DATA_ONLY = os.environ.get("DATA_ONLY") == "1"
WINDOW = os.environ.get("WINDOW") == "1"
BURST = float(os.environ.get("BURST", "0"))
MIN_PAIRS = int(os.environ.get("MIN_PAIRS", "10"))


def packet_times(pcap, dst_ip, dst_port):
    times = []
    for pkt in PcapReader(pcap):
        if (IP in pkt and TCP in pkt
                and (dst_ip == "any" or pkt[IP].dst == dst_ip)
                and pkt[TCP].dport == dst_port
                and (not DATA_ONLY or len(pkt[TCP].payload) > 0)):
            times.append(float(pkt.time))
    return times


def merge_bursts(times, gap):
    if gap <= 0 or not times:
        return times
    out = [times[0]]
    for prev, t in zip(times, times[1:]):
        if t - prev > gap:
            out.append(t)
    return out


def ipats(times):
    return np.diff(np.array(times))


def pearson(x, y):
    n = min(len(x), len(y))
    if n < MIN_PAIRS or np.std(x[:n]) == 0 or np.std(y[:n]) == 0:
        return None
    r, p = pearsonr(x[:n], y[:n])
    return float(r), float(p), n


def cross_correlation(x, y, max_lag):
    result = {}
    for lag in range(-max_lag, max_lag + 1):
        res = pearson(x[lag:], y) if lag >= 0 else pearson(x, y[-lag:])
        if res:
            result[lag] = res
    return result


if __name__ == "__main__":
    c_pcap, c_ip, c_port, e_pcap, e_ip, e_port = sys.argv[1:7]
    max_lag = int(sys.argv[7]) if len(sys.argv) > 7 else 20

    c_times = packet_times(c_pcap, c_ip, int(c_port))
    e_times = packet_times(e_pcap, e_ip, int(e_port))
    if WINDOW and e_times:
        lo, hi = e_times[0] - 5, e_times[-1] + 5
        c_times = [t for t in c_times if lo <= t <= hi]
    c_times = merge_bursts(c_times, BURST)
    e_times = merge_bursts(e_times, BURST)

    client = ipats(c_times)
    exit_ = ipats(e_times)
    print(f"events: client {len(c_times)}, exit {len(e_times)} -> IPATs: client {len(client)}, exit {len(exit_)}")
    r0 = pearson(client, exit_)
    print("Pearson's R (lag 0): " + (f"{r0[0]:.4f} (p={r0[1]:.3g}, n={r0[2]})" if r0 else "not enough data"))
    cc = cross_correlation(client, exit_, max_lag)
    if cc:
        best = max(cc, key=lambda k: abs(cc[k][0]))
        r, p, n = cc[best]
        print(f"best cross-correlation: R = {r:.4f} at lag {best} (p={p:.3g}, n={n}, {len(cc)} lags tried)")
    else:
        print("cross-correlation: not enough data")

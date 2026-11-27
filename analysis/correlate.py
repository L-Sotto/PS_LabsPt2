#!/usr/bin/env python3
"""IPAT extraction, Pearson's R and lagged cross-correlation for two PCAPs.

usage: correlate.py CLIENT_PCAP CLIENT_DST_IP CLIENT_DST_PORT EXIT_PCAP EXIT_DST_IP EXIT_DST_PORT [MAX_LAG]
"""
import sys
import numpy as np
from scapy.all import PcapReader, IP, TCP
from scipy.stats import pearsonr


def ipats(pcap, dst_ip, dst_port):
    """Inter-packet arrival times (seconds) of TCP packets going to dst_ip:dst_port."""
    times = []
    for pkt in PcapReader(pcap):
        if IP in pkt and TCP in pkt and pkt[IP].dst == dst_ip and pkt[TCP].dport == dst_port:
            times.append(pkt.time)
    return np.array([float(b - a) for a, b in zip(times, times[1:])])


def pearson(x, y):
    """Pearson's R over the common length of x and y (NaN if too short or constant)."""
    n = min(len(x), len(y))
    if n < 3 or np.std(x[:n]) == 0 or np.std(y[:n]) == 0:
        return float("nan")
    return float(pearsonr(x[:n], y[:n])[0])


def cross_correlation(x, y, max_lag):
    """Pearson's R in a loop: shift one list against the other by each lag."""
    result = {}
    for lag in range(-max_lag, max_lag + 1):
        if lag >= 0:
            result[lag] = pearson(x[lag:], y)
        else:
            result[lag] = pearson(x, y[-lag:])
    return result


if __name__ == "__main__":
    c_pcap, c_ip, c_port, e_pcap, e_ip, e_port = sys.argv[1:7]
    max_lag = int(sys.argv[7]) if len(sys.argv) > 7 else 20

    client = ipats(c_pcap, c_ip, int(c_port))
    exit_ = ipats(e_pcap, e_ip, int(e_port))
    print(f"client IPATs: {len(client)}   exit IPATs: {len(exit_)}")
    print(f"Pearson's R (lag 0): {pearson(client, exit_):.4f}")

    cc = {k: v for k, v in cross_correlation(client, exit_, max_lag).items() if v == v}
    if cc:
        best = max(cc, key=lambda k: cc[k])
        print(f"best cross-correlation: R = {cc[best]:.4f} at lag {best}")
    else:
        print("cross-correlation: not enough data")

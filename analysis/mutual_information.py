import sys
import numpy as np
from scapy.all import PcapReader, IP, TCP
import numpy.random as random

WINDOW_SIZE = 0.1

MIN_OVERLAP = 100

def packet_count(pcap, dst_ip, dst_port, start,end):
    counts={}

    for paket in PcapReader(pcap):
        if(IP in paket and TCP in paket and (dst_ip == "any" or paket[IP].dst == dst_ip) and paket[TCP].dport == dst_port):
            timestamp = float(paket.time)

            if start <= timestamp <= end:
                window = int((timestamp - start) / WINDOW_SIZE)
                counts[window] = counts.get(window, 0) + 1

    total_windows= int((end-start)/ WINDOW_SIZE) +1
    result = []
    for i in range(total_windows):
        result.append(counts.get(i, 0))

    return np.array(result)

def mutual_information(x, y):

    if len(x) != len(y) or len(x) < 2:
        raise ValueError("Sequences must have equal length and at least two observations.")
    
    x= np.minimum(x, 2)
    y= np.minimum(y, 2)

    x_values, x_count = np.unique(x, return_counts= True)
    y_values, y_count = np.unique(y, return_counts= True)

    joinCount= {}

    for a,b in zip(x, y):
        joinCount[(a,b)]= joinCount.get((a, b), 0) +1

    total= len(x)
    mi= 0.0

    for (a,b), count in joinCount.items():
        p_xy= count/total
        p_x = x_count[np.where(x_values == a)[0][0]] / total
        p_y = y_count[np.where(y_values == b)[0][0]] / total

        mi += p_xy * np.log2(p_xy / (p_x * p_y))
    return mi

def packet_times(pcap, dst_ip, dst_port):
    times = []

    for packet in PcapReader(pcap):
        if (IP in packet and TCP in packet
                and (dst_ip == "any" or packet[IP].dst == dst_ip)
                and packet[TCP].dport == dst_port):
            times.append(float(packet.time))

    return times


def lag_mutual_information(x, y, maxlag):
    result={}

    for lag in range(-maxlag, maxlag+1):
        if lag > 0:
            x_lag = x[lag:]
            y_lag = y[:-lag]
        elif lag < 0:
            x_lag = x[:lag]
            y_lag = y[-lag:]
        else:
            x_lag = x
            y_lag = y

        if len(x_lag) >= MIN_OVERLAP:
            result[lag] = mutual_information(x_lag, y_lag)

    return result


def significance_test(x, y, max_lag, iterations=200):
    if len(y) <= 2 * max_lag + 1:
        raise ValueError("Sequences are too short for the selected max lag")

    if iterations < 1:
        raise ValueError("Iterations have to be greater than zero")

    results = lag_mutual_information(x, y, max_lag)

    if not results:
        raise ValueError("Not enough overlapping data for the significance test")

    observed = max(results.values())
    random_scores = []

    for _ in range(iterations):
        shift = random.randint(max_lag + 1, len(y) - max_lag)
        shifted_y = np.roll(y, shift)
        results = lag_mutual_information(x, shifted_y, max_lag)

        if results:
            random_scores.append(max(results.values()))

    if not random_scores:
        raise ValueError("Couldn't generate valid permutation scores")

    p_value = (sum(score >= observed for score in random_scores) + 1)/(len(random_scores) + 1)
    return observed, p_value

if __name__ == "__main__":
    c_pcap, c_ip, c_port, e_pcap, e_ip, e_port = sys.argv[1:7]

    c_times = packet_times(c_pcap, c_ip, int(c_port))
    e_times = packet_times(e_pcap, e_ip, int(e_port))

    if not c_times or not e_times:
            print("Error: one or both PCAP files contain no matching packets")
            sys.exit(1)
    

    start = min(min(c_times), min(e_times))
    end = max(max(c_times), max(e_times))
    
    
    client = packet_count(c_pcap, c_ip, int(c_port), start, end)
    exit_ = packet_count(e_pcap, e_ip, int(e_port), start, end)

    # score = mutual_information(client, exit_)

    # print(f"Mutual Information: {score:.4f} bits")

    # results = lag_mutual_information(client, exit_, 20)
    max_lag = 20

    results = lag_mutual_information(client, exit_, max_lag)

    if results:
        best_lag = max(results, key=results.get)
        observed, p_value = significance_test(client, exit_, max_lag)

        print(f"Best Mutual Information: {observed:.4f} bits")
        print(f"Best lag: {best_lag} windows")
        print(f"Permutation pvalue: {p_value:.4f}")
    else:
        print("Not enough data to calculate Mutual Information")

    # if results:
    #     best_lag = max(results, key=results.get)
    #     print(f"Best Mutual Information: {results[best_lag]:.4f} bits")
    #     print(f"Best lag: {best_lag} windows")
    # else:
    #     print("Not enough data to calculate Mutual Information.")
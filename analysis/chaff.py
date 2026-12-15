import argparse
import random
import re
import subprocess
import sys
from pathlib import Path

import numpy as np
from scapy.all import IP, TCP, Raw, PcapReader, PcapWriter


def read_packets(path):
    with PcapReader(str(path)) as reader:
        return list(reader)


def outgoing_packets(packets):
    out = []

    for packet in packets:
        if IP in packet and TCP in packet and packet[TCP].dport == 9001:
            out.append(packet)

    return out


def make_chaff(template, timestamp):
    packet = template.copy()
    packet[IP].remove_payload()

    tcp = template[TCP].copy()
    tcp.remove_payload()
    tcp.seq = 0
    tcp.ack = 0
    tcp.flags = "PA"

    packet = packet/tcp/Raw(load=b"CHAFF")
    packet.time = timestamp

    for layer in (IP, TCP):
        for field in ("len", "chksum"):
            if field in packet[layer].fields:
                delattr(packet[layer], field)

    return packet

def random_padding(real, rate, seed):
    start = float(real[0].time)
    end = float(real[-1].time)
    rng = np.random.default_rng(seed)
    count = rng.poisson(rate * (end - start))
    generator = random.Random(seed)

    times = []

    for _ in range(count):
        timestamp = generator.uniform(start, end)
        times.append(timestamp)

    return sorted(times)




def constant_padding(real, rate):
    start = float(real[0].time)
    end = float(real[-1].time)
    interval = 1.0 / rate

    real_times = []
    chaff = []
    for p in real:
        real_times.append(float(p.time))

    for slot in np.arange(start + interval, end, interval):
        if not any(abs(slot - t) < interval / 2 for t in real_times):
            chaff.append(float(slot))

    return chaff

def adaptive_padding(real, gap, max_per_gap):
    times = []
    chaff = []
    for p in real:
        times.append(float(p.time))

    for left, right in zip(times, times[1:]):
        candidate = left + gap
        inserted = 0

        while candidate < right and inserted < max_per_gap:
            chaff.append(candidate)
            candidate += gap
            inserted += 1

    return chaff





def run_analysis(script, args):
    result = subprocess.run([sys.executable, script, *args],capture_output=True,text=True)
    if result.returncode:
        raise RuntimeError(result.stderr or result.stdout)

    return result.stdout


def main():
    parser = argparse.ArgumentParser(description="Generatoin and evaluation of Tor traffic padding")
    parser.add_argument("--random-rate", type=float, default=0.5)
    parser.add_argument("--constant-rate", type=float, default=2.0)
    parser.add_argument("--adaptive-gap", type=float, default=2.0)
    parser.add_argument("--max-per-gap", type=int, default=3)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()

    if min(args.random_rate, args.constant_rate, args.adaptive_gap) <= 0:
        parser.error("Rates and adaptive gap must be positive.")

    source = Path("captures/two-client")
    output = Path("captures/chaff")
    output.mkdir(parents=True, exist_ok=True)

    exits = (("exit_client1", 80),("exit_client2", 8080),)


    print("\nTor traffic padding")

    for client_index, client in enumerate(("client", "client2")):
        original_path = source / f"{client}.pcap"
        original = read_packets(original_path)
        real = outgoing_packets(original)

        if not real:
            raise RuntimeError(f"No outgoing packets found for {client}.")

        real.sort(key=lambda p: float(p.time))
        template = real[0]

        strategies = {
            "random": random_padding(
                real, args.random_rate, args.seed + client_index
            ),
            "constant": constant_padding(real, args.constant_rate),
            "adaptive": adaptive_padding(
                real, args.adaptive_gap, args.max_per_gap
            ),
        }

        for strategy, timestamps in strategies.items():
            chaff = [make_chaff(template, t) for t in timestamps]
            combined = sorted(original + chaff,key=lambda p: float(p.time))

            destination = output / f"{client}_{strategy}.pcap"

            with PcapWriter(str(destination), append=False) as writer:
                for packet in combined:
                    writer.write(packet)

            overhead = 100 * len(chaff) / len(real)

            print(f"\n{client} - {strategy} padding")
            print(f"Real packets: {len(real)}")
            print(f"Chaff packets: {len(chaff)}")
            print(f"Overhead: {overhead:.1f}%")
            print(f"Saved: {destination}")

            print("\n Correlation results:")

            exit_name, port = (
                ("exit_client1", 80)
                if client == "client"
                else ("exit_client2", 8080)
            )

            common_args = [
                str(destination), "any", "9001",
                str(source / f"{exit_name}.pcap"),
                "100.0.0.50", str(port)
            ]

            print(f"\n  {client} - {exit_name}")

            correlation_output = run_analysis(
                "analysis/correlate.py", common_args
            )

            for line in correlation_output.splitlines():
                if "Pearsons R" in line or "best cross-correlation:" in line:
                    print("   " + line.strip())

            mi_output = run_analysis(
                "analysis/mutual_information.py", common_args
            )

            for line in mi_output.splitlines():
                if (
                    "Best Mutual Information:" in line
                    or "Best lag:" in line
                    or "Permutation p-value:" in line
                ):
                    print("   " + line.strip())

    
if __name__ == "__main__":
    main()

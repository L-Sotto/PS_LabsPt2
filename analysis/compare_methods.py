
import re
import subprocess
import sys

pairs = [
    ("client", "exit_client1", True, 80),
    ("client", "exit_client2", False, 8080),
    ("client2", "exit_client1", False, 80),
    ("client2", "exit_client2", True, 8080),
]

# exit_pcap = "shadow/tor-example/shadow.data/hosts/exit1/eth0.pcap"

# for pair in pairs:
#     print(pair["name"])

#     common_args = [pair["client_pcap"], "any", pair["client_port"],exit_pcap, "any", "80"]

#     print("\nPearson and Cross-correlation")

#     result = subprocess.run(
#         [sys.executable, "analysis/correlate.py", *common_args],
#         capture_output=True,
#         text=True
#     )

#     if result.returncode != 0:
#         print(result.stderr)
#         sys.exit(result.returncode)

#     for pattern in (
#         r"Pearson's R.*",
#         r"best cross-correlation:.*"
#     ):
#         match = re.search(pattern, result.stdout, re.IGNORECASE)
#         print(match.group(0) if match else "Result not found")
#     print("\nMutual Information\n Window size: 100ms")

#     result = subprocess.run(
#         [sys.executable, "analysis/mutual_information.py", *common_args],
#         capture_output=True,
#         text=True
#     )

#     if result.returncode != 0:
#         print(result.stderr)
#         sys.exit(result.returncode)

#     for pattern in (
#         r"Best Mutual Information:.*",
#         r"Best lag:.*",
#         r"Permutation p-value:.*"
#     ):
#         match = re.search(pattern, result.stdout)
#         print(match.group(0) if match else "Result not found")

base = "captures/two-client"

print("\nTor Traffic COrrelation Results\n")

for client, exit_name, matching, port in pairs:
    common_args = [
        f"{base}/{client}.pcap", "any", "9001",
        f"{base}/{exit_name}.pcap", "100.0.0.50", str(port)
    ]

    print(f"\n{client} - {exit_name}")
    print(f"Expected match: {'Yes' if matching else 'No'}")

    result = subprocess.run(
        [sys.executable, "analysis/correlate.py", *common_args],
        capture_output=True, text=True
    )

    if result.returncode != 0:
        print(result.stderr)
        sys.exit(result.returncode)

    for pattern in (
        r"Pearson's R.*",
        r"best cross-correlation:.*"
    ):
        match = re.search(pattern, result.stdout, re.IGNORECASE)
        print(match.group(0) if match else "Result not found")

    result = subprocess.run(
        [sys.executable, "analysis/mutual_information.py", *common_args],
        capture_output=True, text=True
    )

    if result.returncode != 0:
        print(result.stderr)
        sys.exit(result.returncode)

    match = re.search(r"Best Mutual Information:.*", result.stdout)
    print(match.group(0) if match else "MI result not found")

    match = re.search(r"Best lag:.*", result.stdout)
    print(match.group(0) if match else "MI lag not found")

    match = re.search(r"Permutation p.?value:.*", result.stdout, re.IGNORECASE)
    print(match.group(0) if match else "MI p-value not found")


## Lab 6: Running your own Tor test network
This lab sets up a private Tor network using shadow and runs it. Simulation includes multiple Tor clients and relays, generating PCAP traffic captures for the traffic-correlation experiments.
The generated output is saved in shadow/tor-network/shadow.data/hosts/

### Commands (WSL):
```bash
cd /mnt/c/Users/User/Documents/GitHub/PS_LabsPt2
source ~/tornettools-venv/bin/activate
cd shadow/tor-network
rm -rf shadow.data
shadow --template-directory shadow.data.template shadow.yaml
```

## Lab 7: Capturing Traffic from Tor Nodes and Running the Correlation Attack
This lab captures network traffic from the Tor clients and exit nodes using Shadow PCAP collection. The packet captures are used to extract inter-packet arrival times and evaluate traffic-correlation methods.
The shadow saves packet captures in shadow/tor-network/shadow.data/hosts/, the extracted two clients in captures/two-client/ and run the correlation analisys in python analysis/compare_methods.py
The analysis compares Pearson correlation, cross-correlation and mutual information across client and exit traffic traces

### Commands (WSL):
```bash
cd /mnt/c/Users/User/Documents/GitHub/PS_LabsPt2
source ~/tornettools-venv/bin/activate
cd shadow/tor-network
rm -rf shadow.data
shadow --template-directory shadow.data.template shadow.yaml
```

## Lab8: Running an N-1 Attack
implements an N-1 attack against a threshold mix. The attack server identifies the victim, drops messages from other senders and injects dummy messages to force the mix to release a batch

# To run (Windows Powershell):

1º Terminal: 
```bash
cd lab8
python mix_server.py --threshold 5
```
2º Terminal: 
```bash
cd lab8
python attack_server.py --victim alice --threshold 5 --mix-port 9000 --port 8080
```
3º Terminal: 
```bash
cd lab8
python proxy.py --attack-url http://127.0.0.1:8080
```
4º Terminal: 
```bash
cd lab8
python receiver.py --name bob --show-all
```
5º Terminal: 
```bash
cd lab8
python client.py --host 127.0.0.1 --port 9001 --name alice --send bob "secret message"
```

# Project 2: Improving the Attack, and Defending Against It

## Part 1: Finding a Better Correlation Function
The function chosen waas Mutual Information, it is compared with Pearson correlation and cross-correlation using the captured client and exit PCAPs.

# Commands (WSL):
```bash
cd /mnt/c/Users/User/Documents/GitHub/PS_LabsPt2
source ~/tornettools-venv/bin/activate
python analysis/compare_methods.py
```

## Part 2: Chaff Traffic and Traffic Padding
uses Scapy to insert dummy packets into client PCAPs using three padding strategies: random (Poisson), constant-rate and adaptive padding

# Commands (WSL):
```bash
cd /mnt/c/Users/User/Documents/GitHub/PS_LabsPt2
source ~/tornettools-venv/bin/activate
python analysis/chaff.py
```

## Part 3: Defending Against the N-1 Attack
This last part modifies what was done in lab8 mix to defend agaisnt an N-1 attack using mix-generated dummy messages and a heartbeat mechanism.

# To run (Windows Powershell):

1º Terminal: 
```bash
cd lab8
python mix_server.py --threshold 5 --dummy-count 0 --heartbeat --heartbeat-interval 2 --heartbeat-timeout 4
```
or 
```bash
cd lab8
python mix_server.py --threshold 5 --dummy-count 3
```
2º Terminal: 
```bash
cd lab8
python receiver.py --name bob --show-all
```
3º Terminal: 
```bash
cd lab8
python proxy.py --attack-url http://127.0.0.1:8080
```
4º Terminal: 
```bash
cd lab8
python attack_server.py --victim alice --threshold 5 --mix-port 9000 --port 8080
```
5º Terminal: 
```bash
cd lab8
python client.py --host 127.0.0.1 --port 9001 --name alice --send bob "secret message"
```
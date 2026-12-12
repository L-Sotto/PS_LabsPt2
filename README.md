N- 1 Attack simulation

To run:

1ºterminal: python mix_server.py --threshold 5
2ºTerminal: python attack_server.py --victim alice --threshold 5 --mix-port 9000 --port 8080
3ºterminal: python proxy.py --attack-url http://127.0.0.1:8080
4ºterminal: python receiver.py --name bob --show-all
5ºterminal: python client.py --host 127.0.0.1 --port 9001 --name alice --send bob "secret message"
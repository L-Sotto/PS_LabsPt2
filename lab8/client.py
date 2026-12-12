import socket
import json
import argparse
import sys

def send_request(host, port, req):
    with socket.create_connection((host, port), timeout=5) as sock:
        sock.sendall((json.dumps(req) + "\n").encode("utf-8"))
        reader= sock.makefile("r", encoding= "utf-8")
        resp = reader.readline()

        if not resp:
            raise ConnectionError("The mix closed connection")

        return json.loads(resp)

def main():
    parser = argparse.ArgumentParser(description="Send msg through the Mix")
    parser.add_argument("--host", default= "127.0.0.1")
    parser.add_argument("--port", type=int, default= 9000)
    parser.add_argument("--name", required= True, help= "Sender name")
    parser.add_argument("--send", nargs=2, metavar=("RECIPIENT", "MESSAGE"),required=True, help="Recipient and message to send")
    args = parser.parse_args()
    recipient, body = args.send

    request = {
        "type": "send",
        "from": args.name,
        "to": recipient,
        "body": body,
    }

    try:
        response = send_request(args.host, args.port, request)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"Error communicating with mix: {exc}", file=sys.stderr)
        return 1

    if response.get("type") == "ok":
        print("Message accepted by mix.")
        return 0

    print(f"Mix returned: {response}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
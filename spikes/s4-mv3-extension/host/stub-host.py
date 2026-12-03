#!/usr/bin/python3
import json, os, struct, sys, time

log_path = os.environ.get("S4_HOST_LOG")

def log(event, **fields):
    if log_path:
        with open(log_path, "a") as handle:
            handle.write(json.dumps({"event": event, "pid": os.getpid(), "at": time.time(), **fields}) + "\n")

log("start", argv=sys.argv[1:])
while True:
    header = sys.stdin.buffer.read(4)
    if len(header) < 4:
        break
    message = json.loads(sys.stdin.buffer.read(struct.unpack("=I", header)[0]))
    reply = json.dumps({"type": "pong", "nonce": message.get("nonce"), "pid": os.getpid(), "caller": sys.argv[1:]}).encode()
    sys.stdout.buffer.write(struct.pack("=I", len(reply)) + reply)
    sys.stdout.buffer.flush()
log("exit")

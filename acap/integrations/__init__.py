"""Optional delivery jobs. Capture and recovery do not import these."""
import json
import sys

from .. import private
from .sender import address, send


def deliver(action, config, location):
    settings = config.get(action)
    if not isinstance(settings, dict):
        raise ValueError(f"add [{action}] to the config; see acap {action} --help")
    if action == "send":
        if settings.keys() != {"host", "port", "token_file"} or "archive" not in config:
            raise ValueError("set archive and [send] host, port and token_file")
        endpoint = address(settings["host"], settings["port"])
        token = private.token(location(settings["token_file"]))
        result = send(location(config["archive"]), endpoint, token)
        print(json.dumps(result))
        return 0

    from .receiver import Receiver
    if (config.keys() != {"receive"} or settings.keys() != {"directory", "listen", "port", "peers"}
            or not isinstance(settings["peers"], dict)):
        raise ValueError("use a receiver config with [receive] directory, listen, port and [receive.peers.NAME]")
    endpoint = address(settings["listen"], settings["port"])
    peers = {}
    for name, peer in settings["peers"].items():
        if not isinstance(peer, dict) or peer.keys() != {"host", "token_file"}:
            raise ValueError("set host and token_file per receiver peer")
        host, _ = address(peer["host"], settings["port"])
        peers[name] = host, private.token(location(peer["token_file"]))
    with Receiver(endpoint, location(settings["directory"]), peers) as server:
        print(f"acap: receiving on {endpoint[0]}:{endpoint[1]} for {len(peers)} peers",
              file=sys.stderr, flush=True)
        server.serve_forever()
    return 0

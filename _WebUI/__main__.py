"""Start the NTA web panel (a separate process, read-only towards the engine's database):

    sudo ./NTA/bin/python3 -m _WebUI                    # bind to the NTA address on WEBUI['interface'] (MGMT)
    sudo ./NTA/bin/python3 -m _WebUI --host 127.0.0.1   # local test on the NTA machine only

Run it from the project root with the venv interpreter (plain `sudo python3` is the system
Python without Flask). Use the same user as the engine: read-only access to a WAL database
still needs the -shm file the engine (root) created."""
import argparse
import fcntl
import logging
import os
import socket
import struct

from log_config import setup_logging

logger = logging.getLogger("NTA.webui")


def interface_ip(name):
    """IPv4 address of a local interface (Linux, no extra dependency)"""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        packed = fcntl.ioctl(s.fileno(), 0x8915, struct.pack("256s", name[:15].encode()))  # SIOCGIFADDR
        return socket.inet_ntoa(packed[20:24])


def main():
    import startup_config as cfg
    conf = cfg.WEBUI
    parser = argparse.ArgumentParser(description="NTA web panel (read-only)")
    parser.add_argument("--host", default=conf.get("host"))
    parser.add_argument("--port", type=int, default=conf.get("port", 8080))
    parser.add_argument("--db", help="path to NTA.db (default: _DB/NTA.db)")
    args = parser.parse_args()
    setup_logging()

    host = args.host
    if not host:
        try:
            host = interface_ip(conf.get("interface"))
        except OSError as e:
            raise SystemExit(f"Cannot read the address of {conf.get('interface')} ({e}). "
                             f"Set WEBUI['host'] or use --host.")

    try:
        os.nice(10)                       # the engine always wins the CPU
    except OSError:
        pass

    from _WebUI.app import create_app
    app = create_app(db_path=args.db)
    scheme = "https" if conf.get("https") else "http"
    logger.info("NTA panel on %s://%s:%s (allowed: %s) - read-only access to the database",
                scheme, host, args.port, ", ".join(conf.get("allowed_networks", [])))
    if conf.get("https"):
        # waitress has no TLS - the built-in server is enough for a single admin in the lab
        app.run(host=host, port=args.port, ssl_context=(conf["cert_file"], conf["key_file"]),
                threaded=True, debug=False)
    else:
        from waitress import serve
        serve(app, host=host, port=args.port, threads=4)


if __name__ == "__main__":
    main()

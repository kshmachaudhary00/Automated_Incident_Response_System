"""Optional RFC-style TCP/UDP syslog listener for managed environments.

Start with ``python backend/syslog_receiver.py`` after configuring the database.
The listener is local-only by default; allow remote sender CIDRs explicitly.
"""

import ipaddress
import logging
import socket
import socketserver
import sys
import threading
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app import app as flask_app  # noqa: E402
from services.log_ingestion_service import archive_log_line  # noqa: E402


MAX_SYSLOG_BYTES = 16384


def _allowed_networks():
    return [
        ipaddress.ip_network(item, strict=False)
        for item in flask_app.config.get("SYSLOG_ALLOWED_NETWORKS", ())
    ]


def _accept_sender(address: str, networks) -> bool:
    try:
        sender = ipaddress.ip_address(address)
        return any(sender.version == network.version and sender in network for network in networks)
    except ValueError:
        return False


def _handle_event(raw: bytes, transport: str, address: str, networks):
    if not _accept_sender(address, networks):
        logging.warning("Ignored syslog event from sender outside configured allowlist: %s", address)
        return
    if len(raw) > MAX_SYSLOG_BYTES:
        logging.warning("Ignored syslog event larger than %s bytes from %s", MAX_SYSLOG_BYTES, address)
        return
    message = raw.decode("utf-8", errors="replace").strip()
    if not message:
        return
    try:
        with flask_app.app_context():
            archive_log_line(
                line=message,
                source=f"Syslog {transport.upper()}",
                source_host=address,
                payload={"transport": transport.lower(), "sender_ip": address},
                actor_name="Syslog Receiver",
            )
    except Exception:
        logging.exception("Could not process syslog event from %s", address)


class _UDPHandler(socketserver.BaseRequestHandler):
    def handle(self):
        message, _socket = self.request
        _handle_event(message, "udp", self.client_address[0], self.server.allowed_networks)


class _TCPHandler(socketserver.StreamRequestHandler):
    def handle(self):
        buffer = bytearray()
        self.connection.settimeout(60)
        while True:
            try:
                chunk = self.connection.recv(4096)
            except OSError:
                return
            if not chunk:
                return
            buffer.extend(chunk)
            while buffer:
                # RFC 6587 octet-counted frame: <byte-length><space><message>.
                separator = buffer.find(b" ", 0, 7)
                if separator > 0 and buffer[:separator].isdigit():
                    frame_length = int(buffer[:separator])
                    if frame_length > MAX_SYSLOG_BYTES:
                        logging.warning("Ignored oversized TCP syslog event from %s", self.client_address[0])
                        return
                    frame_start = separator + 1
                    if len(buffer) < frame_start + frame_length:
                        break
                    message = bytes(buffer[frame_start:frame_start + frame_length])
                    del buffer[:frame_start + frame_length]
                    _handle_event(message, "tcp", self.client_address[0], self.server.allowed_networks)
                    continue

                newline = buffer.find(b"\n")
                if newline >= 0:
                    if newline > MAX_SYSLOG_BYTES:
                        logging.warning("Ignored oversized TCP syslog event from %s", self.client_address[0])
                    else:
                        message = bytes(buffer[:newline])
                        _handle_event(message, "tcp", self.client_address[0], self.server.allowed_networks)
                    del buffer[:newline + 1]
                    continue
                if len(buffer) > MAX_SYSLOG_BYTES:
                    logging.warning("Ignored oversized TCP syslog event from %s", self.client_address[0])
                    return
                break


class _ThreadingUDPServer(socketserver.ThreadingMixIn, socketserver.UDPServer):
    daemon_threads = True
    allow_reuse_address = True


class _ThreadingTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    daemon_threads = True
    allow_reuse_address = True


def main():
    host = flask_app.config.get("SYSLOG_BIND_HOST", "127.0.0.1")
    port = int(flask_app.config.get("SYSLOG_PORT", 5514))
    networks = _allowed_networks()
    if not networks:
        raise RuntimeError("SYSLOG_ALLOWED_NETWORKS must contain at least one sender CIDR.")

    address_family = socket.AF_INET6 if ":" in host else socket.AF_INET
    udp_server_type = type("UDPServer", (_ThreadingUDPServer,), {"address_family": address_family})
    tcp_server_type = type("TCPServer", (_ThreadingTCPServer,), {"address_family": address_family})
    udp_server = udp_server_type((host, port), _UDPHandler)
    tcp_server = tcp_server_type((host, port), _TCPHandler)
    udp_server.allowed_networks = networks
    tcp_server.allowed_networks = networks

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    logging.info(
        "AIRS syslog receiver listening on %s:%s TCP/UDP; allowed sender networks: %s",
        host,
        port,
        ", ".join(str(network) for network in networks),
    )
    tcp_thread = threading.Thread(target=tcp_server.serve_forever, name="airs-syslog-tcp", daemon=True)
    tcp_thread.start()
    try:
        udp_server.serve_forever()
    except KeyboardInterrupt:
        logging.info("Stopping AIRS syslog receiver.")
    finally:
        tcp_server.shutdown()
        udp_server.server_close()
        tcp_server.server_close()


if __name__ == "__main__":
    main()

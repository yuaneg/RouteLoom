"""End-to-end client / interactive service / OpenVPN test with no adapter or external peer."""
import argparse
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time


def certificate(folder, name):
    subprocess.run([
        "openssl", "req", "-x509", "-new", "-nodes", "-days", "1", "-newkey", "rsa:2048",
        "-subj", "/CN=RouteLoom-local-" + name, "-keyout", name + ".key", "-out", name + ".crt",
    ], cwd=folder, check=True, capture_output=True)
    fingerprint = subprocess.check_output([
        "openssl", "x509", "-in", name + ".crt", "-noout", "-fingerprint", "-sha256",
    ], cwd=folder, text=True)
    return fingerprint.strip().split("=")[-1]


def test(folder, engine, tests, wine):
    server_pin = certificate(folder, "server")
    client_pin = certificate(folder, "client")
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    (folder / "server.conf").write_text(
        f"dev null\nlocal 127.0.0.1\nproto tcp-server\nport {port}\ntls-server\ndh none\n"
        f"cert server.crt\nkey server.key\npeer-fingerprint {client_pin}\n"
        "ifconfig-noexec\nroute-noexec\nifconfig 10.255.252.1 10.255.252.2\nverb 3\n",
        encoding="ascii",
    )
    (folder / "client.ovpn").write_text(
        f"dev tun\nproto tcp-client\nremote 127.0.0.1 {port}\ntls-client\nnobind\n"
        f"peer-fingerprint {server_pin}\nifconfig 10.255.252.2 10.255.252.1\n"
        f"<cert>\n{(folder / 'client.crt').read_text()}</cert>\n"
        f"<key>\n{(folder / 'client.key').read_text()}</key>\n",
        encoding="ascii",
    )
    command = (["wine"] if wine else []) + [str(tests), "loopbackTls", "-o", "result.txt,txt"]
    log = folder / "server.log"
    with log.open("wb") as output, subprocess.Popen(
        [str(engine), "--config", "server.conf"], cwd=folder, stdin=subprocess.DEVNULL,
        stdout=output, stderr=subprocess.STDOUT
    ) as server:
        try:
            until = time.monotonic() + 10
            while b"Listening for incoming TCP" not in log.read_bytes():
                if server.poll() is not None or time.monotonic() > until:
                    raise RuntimeError("OpenVPN loopback server did not start")
                time.sleep(0.05)
            result = subprocess.run(command, cwd=folder, timeout=40,
                                    env={**os.environ, "ROUTELOOM_TEST_LOOPBACK": "1"})
            report = (folder / "result.txt").read_text(encoding="utf-8")
            print(report)
            result.check_returncode()
            if "PASS   : ClientTests::loopbackTls()" not in report or b"Peer Connection Initiated" not in log.read_bytes():
                raise RuntimeError("Missing TLS or Qt success indication")
        except Exception:
            print(log.read_text(errors="replace")[-1600:])
            raise
        finally:
            server.terminate()
            try:
                server.wait(4)
            except subprocess.TimeoutExpired:
                server.kill()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--engine", type=Path, required=True)
    parser.add_argument("--tests", type=Path, required=True)
    parser.add_argument("--wine", action="store_true")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="routeloom-local-") as directory:
        test(Path(directory), args.engine.resolve(), args.tests.resolve(), args.wine)

"""Local OpenVPN TLS tests. --adapter and --tap exercise real Windows interfaces."""
import argparse
from contextlib import contextmanager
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


@contextmanager
def serve(folder, engine, adapter=None, *, login=False, tap=False):
    udp = adapter is not None
    server_pin = certificate(folder, "server")
    client_pin = certificate(folder, "client")
    with socket.socket(type=socket.SOCK_DGRAM if udp else socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    server_proto = "udp4" if udp else "tcp-server"
    client_proto = "udp4" if udp else "tcp-client"
    net = "10.255.251" if adapter == 2 else "10.255.252"
    mode = ""
    options = f"ifconfig {net}.2 {net}.1\n"
    if login:
        # OpenVPN requires --pull for --auth-user-pass. This private TCP
        # fixture pushes no system routes and uses a null network device.
        mode = "mode server\n"
        options += "pull\nauth-user-pass\n"
    if udp:
        extra = "10.255.253.120 255.255.255.252" if adapter == 1 else "10.255.253.121 255.255.255.255"
        # dev null cannot answer ARP. For layer-2 TAP use an on-link next
        # hop, otherwise Windows withdraws the path to the nonexistent peer.
        hop = 2 if tap else 1
        mode = (
            'mode server\npush "topology subnet"\n'
            f'push "ifconfig {net}.2 255.255.255.252"\npush "route-gateway {net}.{hop}"\n'
            'push "route 10.255.253.124 255.255.255.255"\n'
            f'push "route {extra}"\n'
        )
        options = ("windows-driver tap-windows6\npersist-key\npersist-tun\n" if tap
                   else "windows-driver ovpn-dco\n") + "pull\n"
    (folder / "server.conf").write_text(
        f"{mode}dev null\nlocal 127.0.0.1\nproto {server_proto}\nport {port}\ntls-server\ndh none\n"
        f"cert server.crt\nkey server.key\npeer-fingerprint {client_pin}\n"
        f"ifconfig-noexec\nroute-noexec\nifconfig {net}.1 {net}.2\nverb 3\n",
        encoding="ascii",
    )
    (folder / "client.ovpn").write_text(
        f"dev {'tap' if tap else 'tun'}\nproto {client_proto}\nremote 127.0.0.1 {port}\ntls-client\nnobind\n"
        f"peer-fingerprint {server_pin}\n{options}"
        f"<cert>\n{(folder / 'client.crt').read_text()}</cert>\n"
        f"<key>\n{(folder / 'client.key').read_text()}</key>\n",
        encoding="ascii",
    )
    log = folder / "server.log"
    with log.open("wb") as output, subprocess.Popen(
        [str(engine), "--config", "server.conf"], cwd=folder, stdin=subprocess.DEVNULL,
        stdout=output, stderr=subprocess.STDOUT
    ) as server:
        try:
            until = time.monotonic() + 10
            while (b"UDPv4 link local" if udp else b"Listening for incoming TCP") not in log.read_bytes():
                if server.poll() is not None or time.monotonic() > until:
                    raise RuntimeError("OpenVPN loopback server did not start")
                time.sleep(0.05)
            yield
            if b"Peer Connection Initiated" not in log.read_bytes():
                raise RuntimeError("Missing TLS session")
        except Exception:
            print(log.read_text(errors="replace")[-1600:])
            raise
        finally:
            server.terminate()
            try:
                server.wait(4)
            except subprocess.TimeoutExpired:
                server.kill()


def adapter_test(folder, engine, tests, tap=False):
    second = folder / "second"
    second.mkdir()
    with serve(folder, engine, 1, tap=tap), serve(second, engine, 2, tap=tap):
        try:
            subprocess.run([str(tests), "adapterSplit"], cwd=folder, timeout=135, check=True,
                           env={**os.environ, "ROUTELOOM_TEST_ADAPTER": "tap" if tap else "dco"})
        except subprocess.SubprocessError:
            for path in folder.glob("adapter*.log"):
                print(path.read_text(encoding="utf-8", errors="ignore")[-1600:])
            raise


def test(folder, engine, tests, wine):
    second = folder / "second"
    second.mkdir()
    command = (["wine"] if wine else []) + [str(tests), "loopbackTls"]
    with serve(folder, engine), serve(second, engine, login=True):
        subprocess.run(command, cwd=folder, timeout=50, check=True,
                       env={**os.environ, "ROUTELOOM_TEST_LOOPBACK": "1"})


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--engine", type=Path, required=True)
    parser.add_argument("--tests", type=Path, required=True)
    parser.add_argument("--wine", action="store_true")
    devices = parser.add_mutually_exclusive_group()
    devices.add_argument("--adapter", action="store_true", help="use two real Windows DCO adapters and private test routes")
    devices.add_argument("--tap", action="store_true", help="use two dedicated RouteLoom TAP adapters and private test routes")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="routeloom-local-") as directory:
        if args.adapter or args.tap:
            adapter_test(Path(directory), args.engine.resolve(), args.tests.resolve(), args.tap)
        else:
            test(Path(directory), args.engine.resolve(), args.tests.resolve(), args.wine)

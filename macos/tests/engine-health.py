"""Test the bundled OpenVPN on loopback without a helper, routes or real credentials.

Pass --silent to also exercise 140 seconds without any server heartbeats.
"""
import argparse
from contextlib import ExitStack
from pathlib import Path
import re
import signal
import socket
import subprocess
import tempfile
import time

APP = Path(subprocess.check_output(["python3", "packaging/app_name.py"], text=True).strip() + ".app")


ENGINE = (APP / "Contents/MacOS/openvpn").resolve()


def identity(root, name):
    subprocess.run([
        "openssl", "req", "-x509", "-nodes", "-newkey", "rsa:2048", "-days", "1",
        "-subj", "/CN=" + name, "-out", name + ".crt", "-keyout", name + ".key",
    ], cwd=root, check=True, stderr=subprocess.DEVNULL)
    fingerprint = subprocess.check_output([
        "openssl", "x509", "-in", name + ".crt", "-noout", "-fingerprint", "-sha256",
    ], cwd=root, text=True)
    return fingerprint.strip().split("=")[-1]


def stop(process):
    process.kill()
    process.wait(timeout=5)


def check(root, silent):
    server_id = identity(root, "server")
    client_id = identity(root, "client")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as tmp:
        tmp.bind(("127.0.0.1", 0))
        port = str(tmp.getsockname()[1])

    with ExitStack() as resources:
        def launch(name, peer_id, args):
            # Emulate the bridge with an idle datagram pair. Keep the other
            # endpoint open until both OpenVPN processes have stopped.
            bridge, tun = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
            resources.enter_context(bridge)
            with tun, (root / (name + ".log")).open("w") as output:
                proc = subprocess.Popen([
                    ENGINE, "--dev", "tun", "--dev-node", "/dev/fd/0",
                    "--ifconfig-noexec", "--route-noexec", "--proto", "udp",
                    "--port", port, "--verb", "3", "--cert", name + ".crt",
                    "--key", name + ".key", "--peer-fingerprint", peer_id, *args,
                ], cwd=root, stdin=tun, stdout=output, stderr=subprocess.STDOUT)
            resources.callback(stop, proc)
            return proc

        def log():
            return (root / "client.log").read_text()

        timers = [] if silent else ["--ping", "1", "--push", "ping 1", "--push", "ping-restart 6"]
        server = launch("server", client_id, [
            "--local", "127.0.0.1", "--mode", "server", "--tls-server", "--dh", "none",
            "--topology", "subnet", "--ifconfig", "10.228.11.1", "255.255.255.0",
            "--ifconfig-pool", "10.228.11.10", "10.228.11.12", "255.255.255.0",
            "--push", "topology subnet", *timers,
        ])
        deadline = time.monotonic() + 10
        server_log = root / "server.log"
        while "Initialization Sequence Completed" not in server_log.read_text():
            assert server.poll() is None and time.monotonic() < deadline, server_log.read_text()
            time.sleep(0.1)
        client = launch("client", server_id, [
            "--remote", "127.0.0.1", "--nobind", "--client", "--ping", "10",
            "--ping-restart", "0", "--remap-usr1", "SIGTERM",
        ])
        deadline = time.monotonic() + 15
        while "Initialization Sequence Completed" not in log():
            assert server.poll() is None, (root / "server.log").read_text()
            assert client.poll() is None and time.monotonic() < deadline, log()
            time.sleep(0.1)
        for _ in range(14 if silent else 4):
            assert client.poll() is None and server.poll() is None, log()
            client.send_signal(signal.SIGUSR2)
            time.sleep(10 if silent else 1.5)
        stats = [int(value) for value in re.findall(r"Auth read bytes,(\d+)", log())]
        assert len(stats) >= 2 and client.poll() is None, log()
        assert "TUN/TAP write bytes,0" in log(), log()
        if silent:
            assert max(stats) == 0 and "ping-restart 0" in log(), log()
            print("Silent server, no idle disconnect after 140 seconds PASS")
        else:
            assert stats[-1] > stats[0] and "Timers: ping 1, ping-restart 6" in log(), log()
            stop(server)
            client.wait(timeout=12)
            assert "Inactivity timeout (--ping-restart)" in log(), log()
            print("Authenticated keepalive, server timer override and peer loss PASS")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--silent", action="store_true")
    options = parser.parse_args()
    with tempfile.TemporaryDirectory() as folder:
        check(Path(folder), False)
        if options.silent:
            check(Path(folder), True)

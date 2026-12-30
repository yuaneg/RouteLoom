"""Exercise the packaged Rust-to-Swift protocol with a local, synthetic engine."""
import json
import os
from pathlib import Path
import select
import shutil
import subprocess
import tempfile

APP = Path(subprocess.check_output(["python3", "packaging/app_name.py"], text=True).strip() + ".app")


CLIENT = subprocess.check_output(["python3","packaging/app_name.py","executableName"],text=True).strip()
DATA = subprocess.check_output(["python3","packaging/app_name.py","dataFolder"],text=True).strip()


def check(root, lines, kinds, success, probe=True):
    engine = root / "openvpn"
    engine.write_text("#!/bin/sh\n" + "".join(f"echo '{line}'\n" for line in lines)
                      + "exec /bin/sleep 5\n")
    engine.chmod(0o700)
    args = [root / CLIENT, "--profile", "--events"]
    if probe:
        args.append("--probe")
    payload = dict(id="sample", path=str(root / "client.ovpn"), certOnly=True)
    with subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          env=dict(os.environ, HOME=str(root)), bufsize=0) as process:
        try:
            process.stdin.write((json.dumps(payload) + "\n").encode())
            for kind in kinds:
                assert select.select([process.stdout], [], [], 6)[0], kind
                line = process.stdout.readline()
                assert line and json.loads(line)["kind"] == kind, (kind, line)
            process.stdin.close()
            assert (process.wait(timeout=6) == 0) == success
        finally:
            if process.poll() is None:
                process.kill()


with tempfile.TemporaryDirectory() as folder:
    root = Path(folder).resolve()
    shutil.copy2(APP / "Contents/MacOS" / CLIENT, root)
    (root / "client.ovpn").write_text("client\ndev tun\nremote 127.0.0.1 1194\n")
    store = root / "Library/Application Support" / DATA
    cache = store / "Pushed"
    cache.mkdir(parents=True)
    (store / "profiles.json").write_text('{"format":"RouteLoom/2","profiles":[{"id":"sample"}]}')
    check(root, ["AUTH_FAILED"], ["dial", "error"], False)
    check(root, ["Initialization Sequence Completed"], ["dial", "authenticated"], True)
    # No routes and no DNS. No helper, physical interface, or actual tunnel required.
    check(root, ["PUSH_REPLY,ifconfig 10.219.218.7 10.219.218.1",
                 "Initialization Sequence Completed"],
          ["dial", "authenticated", "noRoutes"], True, probe=False)
    assert (cache / "sample").read_text() == ""
    print("Engine auth failure / probe / zero-route connection / shutdown PASS")

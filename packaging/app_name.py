"""Validate shared build identities before using them in paths or scripts."""
import json
from pathlib import Path
import plistlib
import re
import sys
import unicodedata

ROOT = Path(__file__).resolve().parents[1]


def settings():
    config = json.loads((ROOT / "config.json").read_text(encoding="utf-8"))
    for key in ("appName", "dataFolder"):
        name = config.get(key)
        if (not isinstance(name, str) or not name or name != name.strip()
                or name.startswith((".", "-")) or name.lower().endswith(".app")
                or len(name.encode()) > 120
                or any(c in "/:" or unicodedata.category(c) in {"Cc", "Zl", "Zp"} for c in name)):
            raise SystemExit(f"config.json 中的 {key} 需要有效名称，不能包含路径或 .app 后缀")
    for key in ("bundleId", "helperName", "executableName", "uiExecutableName"):
        value = config.get(key)
        if not isinstance(value, str) or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]*(?:\.[a-zA-Z0-9][a-zA-Z0-9_-]*)*", value) or len(value)>80:
            raise SystemExit(f"config.json 中的 {key} 无效")
        if key in ("bundleId", "helperName") and ("." not in value or "_" in value or value.lower().startswith("com.apple.")):
            raise SystemExit(f"{key} 需要独立的反向域名标识")
    if len({config["executableName"].lower(), config["uiExecutableName"].lower(), "openvpn"}) != 3:
        raise SystemExit("可执行文件名称冲突")
    if config["helperName"].lower() == config["bundleId"].lower()+".users":
        raise SystemExit("助手路径与授权文件冲突")
    return config


def render(c, target):
    desktop = ROOT / "macos" / "desktop"
    info = plistlib.loads((desktop/"Info.plist").read_bytes())
    version = (ROOT / "VERSION").read_text().strip()
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
        raise SystemExit("Invalid VERSION")
    info.update(CFBundleVersion=version, CFBundleShortVersionString=version,
                CFBundleIdentifier=c["bundleId"], CFBundleExecutable=c["uiExecutableName"],
                CFBundleName=c["appName"], CFBundleDisplayName=c["appName"],
                NetworkHelperLabel=c["helperName"], ClientExecutable=c["executableName"],
                ProfileDirectory=c["dataFolder"])
    (target/"Info.plist").write_bytes(plistlib.dumps(info))
    for file in ("install.sh","uninstall.sh","network.plist"):
        text = (desktop/file).read_text()
        for key in ("bundleId","helperName","executableName"):
            text = text.replace("@"+key+"@",c[key])
        (target/"Resources"/file).write_text(text)


if __name__ == "__main__":
    c = settings()
    if sys.argv[1:2] == ["--render"]:
        render(c, Path(sys.argv[2]))
    else:
        print(c[sys.argv[1] if len(sys.argv)>1 else "appName"])

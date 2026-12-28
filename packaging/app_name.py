"""Read the public app name before constructing any output paths."""
import json
from pathlib import Path
import unicodedata

def app_name():
    config = json.loads((Path(__file__).resolve().parents[1] / "config.json").read_text(encoding="utf-8"))
    name = config.get("appName")
    if (not isinstance(name, str) or not name or name != name.strip()
            or name.startswith((".", "-")) or name.lower().endswith(".app")
            or len(name.encode("utf-8")) > 120
            or any(c in "/:" or unicodedata.category(c) in {"Cc", "Zl", "Zp"} for c in name)):
        raise SystemExit("config.json 中的 appName 需为有效应用名称，请勿包含路径、换行或 .app 后缀")
    return name

if __name__ == "__main__":
    print(app_name())

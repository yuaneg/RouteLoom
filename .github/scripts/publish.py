"""Publish Windows first, then complete the same tagged release with macOS."""
import hashlib
import json
import os
from pathlib import Path
import plistlib
import re
import subprocess
import zipfile

WINDOWS = {"RouteLoom-Windows-x64-Setup.exe": "RouteLoom-Windows-x64-Setup.sha256"}
MACOS = {
    "RouteLoom-macOS-universal.dmg": "dmg-SHA256SUMS.txt",
    "RouteLoom-macOS-universal.zip": "SHA256SUMS.txt",
    "RouteLoom-engine-sources.tar.gz": "engine-SHA256SUMS.txt",
}
PENDING = "macOS 安装包将在构建和校验完成后添加到本页。"
READY = ("下载 `RouteLoom-macOS-universal.dmg`，将应用拖到「应用程序」。ZIP 包含同一应用。"
         "使用 ad-hoc 签名，未经 Apple 公证。镜像校验值见 `dmg-SHA256SUMS.txt`。")


def check(ok, message):
    if not ok:
        raise SystemExit(message)


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as data:
        while block := data.read(1024 * 1024):
            digest.update(block)
    return digest.hexdigest()


def verify(files, version):
    for package, checksum in files.items():
        path = Path(package)
        check(path.stat().st_size > 0, f"Empty package: {package}")
        check(Path(checksum).read_text("ascii").split() == [sha256(path), package],
              f"Bad checksum or file name: {checksum}")
    if files == WINDOWS:
        check(Path("windows-version.txt").read_text("ascii").strip() == version,
              "Windows installer version does not match tag")
    else:
        with zipfile.ZipFile("RouteLoom-macOS-universal.zip") as archive:
            info, = [n for n in archive.namelist()
                     if n.endswith(".app/Contents/Info.plist") and n.count("/") == 2]
            app = plistlib.loads(archive.read(info))
        check(app["CFBundleShortVersionString"] == app["CFBundleVersion"] == version,
              "macOS bundle version does not match tag")


def gh(*args, data=None):
    return subprocess.check_output(["gh", *args], input=data, text=True)


def version(tag):
    return tuple(map(int, tag[1:].split("."))) if re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", tag) else ()


def publish(repo, tag, commit, platform):
    check(version(tag) and platform in ("windows", "macos", "both"), "Invalid release input")
    marker = f"<!-- RouteLoom {commit} -->"
    api = f"repos/{repo}/releases"
    windows = set(WINDOWS) | set(WINDOWS.values())

    def lookup():
        # Include our own draft if an earlier upload was interrupted.
        pages = json.loads(gh("api", f"{api}?per_page=100", "--paginate", "--slurp"))
        releases = [r for page in pages for r in page]
        current = next((r for r in releases if r["tag_name"] == tag), None)
        newer = any(not r["draft"] and not r["prerelease"] and version(r["tag_name"]) > version(tag)
                    for r in releases)
        return current, newer

    def edit(release, **fields):
        gh("api", f"{api}/{release['id']}", "--method", "PATCH", "--input", "-",
           data=json.dumps(fields))

    def assets(release):
        return {a["name"]: a for a in release["assets"] if a["state"] == "uploaded" and a["size"]}

    for stage in (["windows", "macos"] if platform == "both" else [platform]):
        files = WINDOWS if stage == "windows" else MACOS
        verify(files, tag[1:])
        release, _ = lookup()
        if not release:
            check(stage == "windows", "Publish Windows before attaching macOS")
            name = gh("api", f"repos/{repo}/contents/macos/config.json?ref={commit}",
                      "-H", "Accept: application/vnd.github.raw+json")
            title = json.loads(name)["appName"]
            notes = f"""## 选择安装包

- **Windows 11 x64（Intel / AMD）** 下载 `RouteLoom-Windows-x64-Setup.exe`。先断开 VPN 并从托盘退出 RouteLoom。可以保留已有的 OpenVPN，安装时按提示授权网络组件。客户端和安装器未签名。校验值见同名 .sha256 文件。
- **macOS 13 及以上（Intel / Apple Silicon）** {PENDING}

[安装说明](https://github.com/{repo}/blob/{tag}/README.md) · [Windows 使用与排障](https://github.com/{repo}/blob/{tag}/windows/README.md)

{marker}
"""
            gh("release", "create", tag, "--repo", repo, "--verify-tag", "--draft",
               "--title", f"{title} {tag}", "--generate-notes", "--notes-file", "-", data=notes)
            release, _ = lookup()
        check(release and not release["prerelease"], "Expected a stable release")
        existing = assets(release)
        names = set(files) | set(files.values())
        if not release["draft"] and names <= existing.keys() and (
                stage == "windows" or PENDING not in (release["body"] or "")):
            print(f"{tag} {stage} already published, preserving existing assets")
            continue
        check(marker in (release["body"] or ""), "Release belongs to a different build")
        if stage == "macos":
            check(not release["draft"] and windows <= existing.keys(), "Windows release is incomplete")
        missing = sorted(names - existing.keys())
        if missing:
            check(not release.get("immutable"), "This release is immutable and cannot accept more assets")
            # Never replace a published file, including on recovery with a different build.
            for name in names & existing.keys():
                check(existing[name].get("digest") == "sha256:" + sha256(Path(name)),
                      f"Conflicting partial upload: {name}")
            gh("release", "upload", tag, *missing, "--repo", repo)
        updated, newer = lookup()
        check(updated and updated["id"] == release["id"] and names <= assets(updated).keys(),
              "Release upload incomplete")
        if stage == "windows":
            # Keep the previous complete release behind /latest until both downloads exist.
            if updated["draft"]:
                edit(updated, draft=False, make_latest="false")
        else:
            check(windows <= assets(updated).keys(), "Missing Windows assets")
            edit(updated, body=updated["body"].replace(PENDING, READY),
                 make_latest="false" if newer else "true")
        print(f"{stage} published: {updated['html_url']}")


if __name__ == "__main__":
    os.chdir("artifacts")
    publish(os.environ["GITHUB_REPOSITORY"], os.environ["RELEASE_TAG"],
            os.environ["RELEASE_COMMIT"], os.environ["PLATFORM"])

"""Upload the two installers and checksums from a manual main run."""
import json
import os
from pathlib import Path

from publish import WINDOWS, MACOS, check, gh, sha256, verify, version


def upload(repo, commit, number):
    tag = f"v{number}"
    check(version(tag), "Invalid VERSION")
    verify(WINDOWS, number)
    verify(MACOS, number)
    files = {**WINDOWS, "RouteLoom-macOS-universal.dmg": "dmg-SHA256SUMS.txt"}
    expected = {name: "sha256:" + sha256(Path(name))
                for name in (*files, *files.values())}
    api = f"repos/{repo}/releases"
    pages = json.loads(gh("api", "--paginate", "--slurp", api))
    matches = [r for page in pages for r in page if r["tag_name"] == tag]
    check(len(matches) <= 1, "Ambiguous release tag")
    notes = ("## Windows 11 x64\n\n下载 `RouteLoom-Windows-x64-Setup.exe`，"
             "用同名 `.sha256` 文件校验。安装包未签名，安装前请断开 VPN 并退出 RouteLoom。\n\n"
             "## macOS 13 及以上\n\n下载 `RouteLoom-macOS-universal.dmg`，"
             "使用 `dmg-SHA256SUMS.txt` 校验。支持 Intel 和 Apple 芯片。"
             "将应用拖入「应用程序」。使用 ad-hoc 签名，未经 Apple 公证。")
    if number == "2.0.35":
        notes = "本版放大了 Windows 托盘和任务栏图标，提供 17 种尺寸。\n\n" + notes
    fields = dict(target_commitish=commit, body=notes, draft=True)
    if matches:
        release = matches[0]
    else:
        fields.update(tag_name=tag, name=f"RouteLoom {tag}")
        release = json.loads(gh("api", api, "--input", "-", data=json.dumps(fields)))
    check(release["draft"], "Refusing to change a published release")
    url = f'{api}/{release["id"]}'
    extra = {"RouteLoom-engine-sources.tar.gz", "engine-SHA256SUMS.txt",
             "RouteLoom-macOS-universal.zip", "SHA256SUMS.txt"}
    for asset in release["assets"]:
        check(asset["name"] in expected or asset["name"] in extra,
              "Unexpected draft attachment: " + asset["name"])
    gh("api", url, "-X", "PATCH", "--input", "-", data=json.dumps(fields))
    for asset in release["assets"]:
        if asset["name"] in extra or asset["state"] != "uploaded":
            gh("api", f'{api}/assets/{asset["id"]}', "-X", "DELETE")
    gh("release", "upload", tag, *expected, "--repo", repo, "--clobber")
    result = json.loads(gh("api", url))
    check(result["draft"] and {a["name"]: a["digest"] for a in result["assets"]} == expected,
          "Draft status or attachment digests differ")
    print(result["html_url"])


if __name__ == "__main__":
    number = Path("VERSION").read_text().strip()
    os.chdir("artifacts")
    upload(os.environ["GITHUB_REPOSITORY"], os.environ["GITHUB_SHA"], number)

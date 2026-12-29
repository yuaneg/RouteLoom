"""Build-time only. Extract the signed Win11 x64 runtime, never run another MSI."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from shutil import copyfile
from subprocess import run
from tempfile import TemporaryDirectory

# Any change in the vendor package requires reviewing the CAB and drivers below.
MSI_SHA256 = "77b20c83628280422ca04d8979ff61e5871592283231b258eec63afd1e8f3bc3"
TAP = "Binary.installer.dll.8D9A59BA_33C1_4CA0_96AF_E7F728DEC8D7"
DCO = "1057B5BE_89F7_469C_A3FD_D6662CD1D229"
FILES = {
    "bin.openvpn.exe": "bin/openvpn.exe",
    "openvpnserv.exe": "bin/openvpnserv.exe",
    "tapctl.exe": "bin/tapctl.exe",
    "libcrypto_3_x64.dll": "bin/libcrypto-3-x64.dll",
    "libssl_3_x64.dll": "bin/libssl-3-x64.dll",
    "libpkcs11_helper_1.dll": "bin/libpkcs11-helper-1.dll",
    "vcruntime140.dll": "bin/vcruntime140.dll",
    "legacy.dll": "ssl/modules/legacy.dll",
    "license.txt": "license.txt",
    "gpl_2.0.txt": "gpl_2.0.txt",
    "LICENSE_OpenSSL.txt": "LICENSE_OpenSSL.txt",
}
# NetAdapterCx 2.1 is the Windows 11 / Server 2022 DCO variant.
for ext in ("inf", "sys", "cat"):
    FILES[f"ovpndco_nx21.{ext}.{DCO}"] = f"drivers/dco/ovpn-dco.{ext}"
    FILES["DRIVER-WHQL." + ext.upper()] = "drivers/tap/" + ("OemVista" if ext == "inf" else "tap0901") + "." + ext


def stage(msi, dest, sevenzip):
    if sha256(msi.read_bytes()).hexdigest() != MSI_SHA256:
        raise ValueError("Unexpected OpenVPN MSI digest")
    with TemporaryDirectory() as folder:
        tmp = Path(folder)

        def extract(archive, kind, *names):
            run([sevenzip, "e", "-y", "-t" + kind, "-o" + folder, str(archive), *names],
                check=True, stdout=-1)

        extract(msi, "Compound", "openvpn.cab", TAP)
        extract(tmp / "openvpn.cab", "Cab", *(f for f in FILES if not f.startswith("DRIVER-WHQL.")))
        extract(tmp / TAP, "PE", ".rsrc/RCDATA/DRIVER-WHQL.*")
        for source, relative in FILES.items():
            out = dest / relative
            out.parent.mkdir(parents=True, exist_ok=True)
            copyfile(tmp / source, out)


def removal_script(dist, dest):
    """Only delete our payload, even if another file was added under Program Files."""
    lines = []
    for path in sorted(dist.rglob("*"), reverse=True):
        relative = str(path.relative_to(dist)).replace("/", "\\").replace("$", "$$")
        action = "RMDir" if path.is_dir() else "Delete"
        fixed = path.relative_to(dist).parts[0] in ("engine", "RouteLoomRoutes.exe")
        root = r"$PROGRAMFILES64\RouteLoom" if fixed else "$INSTDIR"
        lines.append(f'{action} "{root}\\{relative}"\n')
    dest.write_text("".join(lines), encoding="utf-8")


if __name__ == "__main__":
    parser = ArgumentParser()
    parser.add_argument("msi", type=Path)
    parser.add_argument("destination", type=Path)
    parser.add_argument("--sevenzip", default="7z")
    parser.add_argument("--removal-script", type=Path)
    args = parser.parse_args()
    stage(args.msi, args.destination, args.sevenzip)
    if args.removal_script:
        removal_script(args.destination.parent, args.removal_script)

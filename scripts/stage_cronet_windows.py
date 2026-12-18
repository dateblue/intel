"""Stage the exact Windows Cronet DLL locked in the core's go.mod and go.sum."""
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys


def stage(arch, output):
    if arch not in {"amd64", "arm64"}:
        raise ValueError("unexpected Windows architecture")
    root = Path(__file__).resolve().parents[1]
    module = "github.com/sagernet/cronet-go/lib/windows_" + arch
    versions = re.findall(r"^\s*" + re.escape(module) + r"\s+(v\S+)", (root / "go.mod").read_text(), re.M)
    if len(versions) != 1:
        raise ValueError("missing or ambiguous Windows Cronet version")
    version = versions[0]
    locked = (root / "go.sum").read_text().splitlines()
    meta = json.loads(subprocess.check_output(
        ["go", "mod", "download", "-json", module + "@" + version], cwd=root))
    if meta["Path"] != module or meta["Version"] != version:
        raise ValueError("unexpected downloaded module")
    for suffix, key in [("", "Sum"), ("/go.mod", "GoModSum")]:
        if f"{module} {version}{suffix} {meta[key]}" not in locked:
            raise ValueError("Windows Cronet checksum differs from committed go.sum")
    dll = Path(meta["Dir"]) / "libcronet.dll"
    with dll.open("rb") as src:
        if src.read(2) != b"MZ":
            raise ValueError("invalid Windows Cronet DLL")
    shutil.copyfile(dll, output / dll.name)
    print("Staged", module, version, meta["Sum"])


if __name__ == "__main__":
    stage(sys.argv[1], Path(sys.argv[2]))

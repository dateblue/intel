"""Set private APK version fields without changing application identity or signing."""
import re
import sys
from pathlib import Path


def update_version(path: Path, name: str, run_number: int) -> int:
    if not re.fullmatch(r"[0-9A-Za-z][0-9A-Za-z.+-]{0,127}", name):
        raise ValueError("invalid APK versionName")
    if not 1 <= run_number <= 999_999:
        raise ValueError("unexpected workflow run number")
    # Leave ample space for future private builds and remain below Android limits.
    code = 1_000_000 + run_number
    data = path.read_text(encoding="utf-8")
    for key, value in (("VERSION_CODE", str(code)), ("VERSION_NAME", name)):
        pattern = rf"(?m)^{key}=[^\r\n]*$"
        data, count = re.subn(pattern, lambda _: f"{key}={value}", data)
        if count != 1:
            raise ValueError(f"expected exactly one {key} in {path}, found {count}")
    path.write_text(data, encoding="utf-8")
    return code


if __name__ == "__main__":
    if len(sys.argv) != 4:
        raise SystemExit("usage: set_android_version.py VERSION_PROPERTIES VERSION_NAME RUN_NUMBER")
    print("Private APK versionCode:", update_version(Path(sys.argv[1]), sys.argv[2], int(sys.argv[3])))

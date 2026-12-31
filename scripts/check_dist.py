"""Check that both packages contain the exact native files tested in CI."""

import tarfile
import zipfile
from pathlib import Path


def check():
    wheel, = Path("dist").glob("*.whl")
    source, = Path("dist").glob("*.tar.gz")
    prefix = source.name.removesuffix(".tar.gz")
    if not wheel.name.startswith(prefix + "-"):
        raise ValueError("wheel and source versions differ")
    base = Path("secimport/backends/ebpf")
    with zipfile.ZipFile(wheel) as whl, tarfile.open(source) as tar:
        for arch in ("aarch64", "x86_64"):
            folder = base / "bin" / arch
            for path in (folder / "secimport", folder / "secimport-loader",
                         folder / "libsecimport_sdt.so", base / f"secimport.{arch}.bpf.o"):
                data = path.read_bytes()
                entry = tar.getmember(f"{prefix}/{path}")
                if not data or whl.read(str(path)) != data or tar.extractfile(entry).read() != data:
                    raise ValueError(f"packaged bytes differ for {path}")
                if path.suffix == "":
                    mode = whl.getinfo(str(path)).external_attr >> 16
                    if not mode & entry.mode & 0o100:
                        raise ValueError(f"lost executable mode for {path}")
                print(f"Verified {path} in both distributions")


if __name__ == "__main__":
    check()

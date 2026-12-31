#!/usr/bin/env python3
"""Run offline kernel integration tests in exact, locally resolved Python images."""

import argparse
import hashlib
import json
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_IMAGES = (
    "python:3.11-slim",
    "python:3.14-slim",
    "python:latest",
    "python:slim",
    "python:alpine",
    "python:3.16-rc-slim",
)


def docker(*args):
    return subprocess.check_output(["docker", *map(str, args)], text=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("images", nargs="*", default=DEFAULT_IMAGES)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--report", type=Path)
    parser.add_argument("--tracefs", help="mount this Docker-host tracefs directory read-only")
    args = parser.parse_args()
    binary = args.binary.resolve(strict=True)
    binary_hash = hashlib.sha256(binary.read_bytes()).hexdigest()
    records = []
    for image in args.images:
        info = json.loads(docker("image", "inspect", image))[0]
        official = [
            d
            for d in info["RepoDigests"]
            if d.split("@")[0] in {"python", "library/python", "docker.io/library/python"}
        ]
        if "@" in image:
            official = [d for d in official if d.split("@")[1] == image.split("@")[1]]
        digest = next(iter(official), None)
        if not digest:
            raise SystemExit(
                f"Missing Python image digest for {image}. Pull the official image first."
            )
        print(f"Testing {image} at {digest}", flush=True)
        cmd = [
            "run",
            "--rm",
            "--pull=never",
            "--network=none",
            "--read-only",
            "--tmpfs",
            "/tmp:rw,exec,nosuid,nodev,size=128m",
            "--pids-limit",
            "128",
            "--cap-drop=ALL",
            "--cap-add=BPF",
            "--cap-add=PERFMON",
            "--cap-add=SYS_PTRACE",
            "--cap-add=SYS_ADMIN",
            "--security-opt=no-new-privileges",
            "--security-opt=seccomp=unconfined",
            "--mount",
            f"type=bind,src={binary},dst=/opt/secimport,readonly",
            "--mount",
            f"type=bind,src={ROOT / 'tests/containers'},dst=/checks,readonly",
            "--mount",
            f"type=bind,src={ROOT / 'secimport/backends/common/syscalls'},dst=/opt/syscalls,readonly",
            "--workdir=/tmp",
            digest,
            "sh",
            "-ec",
            "if [ ! -r /sys/kernel/tracing/events/raw_syscalls/sys_enter/id ]; then "
            "mount -t tracefs -o ro tracefs /sys/kernel/tracing; fi; exec python3 -IB /checks/suite.py",
        ]
        if args.tracefs:
            cmd[1:1] = ["--mount", f"type=bind,src={args.tracefs},dst=/sys/kernel/tracing,readonly"]
        evidence = json.loads(docker(*cmd))
        # Without BPF capabilities attachment must fail before application code.
        refusal = docker(
            "run",
            "--rm",
            "--pull=never",
            "--network=none",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--tmpfs",
            "/tmp:rw,exec,nosuid,nodev,size=32m",
            "--mount",
            f"type=bind,src={binary},dst=/opt/secimport,readonly",
            "--workdir=/tmp",
            digest,
            "sh",
            "-ec",
            """echo 'open("released", "w").close()' > subject.py
if /opt/secimport trace --entrypoint subject.py 2>diagnostic; then exit 1; fi
test ! -e released && test -s diagnostic && echo refused""",
        )
        if refusal.strip() != "refused":
            raise RuntimeError("application barrier check failed")
        evidence["unprivileged_attach"] = "refused before workload"
        records.append({"image": image, "digest": digest, "binary_sha256": binary_hash, **evidence})
        print(json.dumps(records[-1]), flush=True)
    if args.report:
        args.report.write_text(json.dumps(records, indent=2) + "\n")


if __name__ == "__main__":
    main()

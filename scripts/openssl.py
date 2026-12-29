#!/usr/bin/env python3
"""Build the pinned static libcrypto used by Ares from a verified upstream tarball."""
import argparse
import hashlib
import os
from pathlib import Path
import subprocess
import tarfile

from build import TARGETS

VERSION = "3.5.10"
ARCHIVE = "openssl-" + VERSION
SHA256 = "809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03"
CONFIG = {"linux-x64": "linux-x86_64", "linux-arm64": "linux-aarch64",
          "windows-x64": "mingw64"}
OPTS = ("no-tests no-shared no-module no-dso no-legacy no-engine no-docs no-apps no-ssl "
        "no-ssl3 no-tls1 no-dtls no-ocsp no-cms no-sm2 no-srp no-idea no-zlib no-comp "
        "no-weak-ssl-ciphers no-autoload-config").split()


def unpack(archive, root):
    with archive.open("rb") as fp:
        if hashlib.file_digest(fp, "sha256").hexdigest() != SHA256:
            raise SystemExit("Unexpected OpenSSL source SHA-256")
        fp.seek(0)
        root.mkdir(parents=True)
        with tarfile.open(mode="r:gz", fileobj=fp) as tar:
            tar.extractall(root, filter="data")


def build(target, root, jobs):
    folder = root / target
    folder.mkdir()
    env = dict(os.environ, CC=f"zig cc -target {TARGETS[target]} -Wno-unused-command-line-argument",
               AR="zig ar", RANLIB="zig ranlib")
    for key in ("CFLAGS", "CPPFLAGS", "LDFLAGS", "LIBS", "CROSS_COMPILE", "OPENSSL_LOCAL_CONFIG_DIR"):
        env.pop(key, None)
    def run(*cmd):
        subprocess.run(list(map(str, cmd)), cwd=folder, env=env, check=True)
    assembly = [] if target.startswith("linux-") else ["no-asm"]
    run(root / ARCHIVE / "Configure", CONFIG[target], *OPTS, *assembly, "-O2", "-g0",
        f"-ffile-prefix-map={root}=.", "-fstack-protector-strong", "-ffunction-sections",
        "-fdata-sections", "--prefix=/usr/local")
    run("make", "-j" + str(jobs), "build_generated")
    run("make", "-j" + str(jobs), "libcrypto.a")
    print("For scripts/build.py:", "-I", folder/"include", "-I", root/ARCHIVE/"include",
          "--libcrypto", folder/"libcrypto.a", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path, help="openssl-3.5.10.tar.gz from openssl.org")
    parser.add_argument("--target", choices=[*TARGETS, "all"], required=True)
    parser.add_argument("-o", "--out", required=True, type=Path)
    parser.add_argument("-j", "--jobs", default=3, type=int)
    args = parser.parse_args()
    root = args.out.absolute()
    if os.name != "posix" or args.jobs < 1 or os.path.lexists(root) or not hasattr(tarfile, "data_filter"):
        parser.error("Use POSIX with Python 3.12+, a new output path and positive worker count")
    if any(not (ch.isascii() and (ch.isalnum() or ch in "/-._")) for ch in str(root)):
        parser.error("Use a simple absolute build path without spaces")
    unpack(args.archive, root)
    for name in TARGETS if args.target == "all" else [args.target]:
        build(name, root, args.jobs)

#!/usr/bin/env python3
"""Build Ares for Windows or Linux."""
import argparse
import concurrent.futures
import hashlib
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tempfile
from image_seal import publisher_pin, seal_image

ROOT = Path(__file__).resolve().parents[1]
PORT = ROOT / "platform"
CORE = "adaptive ans cbor decode encode engine huffman lzma manifest patches policy vcdiff phrases spanish english japanese portuguese chinese russian".split()
WIN = "actions controls files forms hash keys language native paint pipeline progress trust window windows".split()
TARGETS = {"linux-x64": "x86_64-linux-gnu.2.28", "linux-arm64": "aarch64-linux-gnu.2.28",
           "windows-x64": "x86_64-windows-gnu"}


def local_target():
    system = {"Linux": "linux", "Windows": "windows"}.get(platform.system())
    arch = {"aarch64": "arm64", "arm64": "arm64", "x86_64": "x64", "amd64": "x64"}.get(platform.machine().lower())
    return f"{system}-{arch}"


def run(*cmd, cwd=None, env=None):
    subprocess.run(list(map(str, cmd)), cwd=cwd, env=env, check=True)


def stage(folder, windows, gui):
    folder.mkdir()
    modules = CORE + (WIN if windows else [])
    for name in modules:
        shutil.copyfile(ROOT / (name + ".blood"), folder / (name + ".blood"))
    if windows:
        shutil.copyfile(ROOT / "package.blood", folder / "package.blood")
        if not gui:
            shutil.copyfile(PORT / "windows" / "cli.blood", folder / "win_cli.blood")
    else:
        for name in ("host.blood", "package.blood"):
            shutil.copyfile(PORT / "posix" / name, folder / name)
    entry = ROOT / "main.blood" if gui else PORT / "cli" / "main.blood"
    shutil.copyfile(entry, folder / "main.blood")


def protect_ir(folder, sanitize):
    attributes = b"sspstrong " + (b"sanitize_address " if sanitize else b"")
    definitions = 0
    for file in folder.glob("*.ll"):
        data = file.read_bytes()
        lines = re.findall(rb"^define .+$", data, flags=re.M)
        groups = set()
        for line in lines:
            group = re.search(rb" #(\d+)(?: comdat)? \{\s*$", line)
            if group is None:
                raise SystemExit(f"Unexpected Blood function declaration in {file.name}")
            groups.add(group[1])
        for group in groups:
            key = b"attributes #" + group + b" = { "
            if data.count(key) != 1:
                raise SystemExit(f"Unexpected Blood function attributes in {file.name}")
            data = data.replace(key, key + attributes)
        if groups:
            file.write_bytes(data)
        definitions += len(lines)
    if not definitions:
        raise SystemExit("No Blood function definitions")
    print("Secured", definitions, "LLVM functions with", attributes.decode().strip(), flush=True)


def build(options, scratch):
    target = options.target
    win = target.startswith("windows")
    if options.gui and not win:
        raise SystemExit("--gui builds the Win32 entry point only")
    if target != local_target() and not options.zig and not options.check:
        raise SystemExit("Cross-linking requires --zig and an OpenSSL build for the selected target")
    source = scratch / "src"
    stage(source, win, options.gui)
    env = dict(os.environ, BLOOD_CPU="x86-64" if target.endswith("x64") else "generic")
    clang = os.environ.get("BLOOD_CC", "clang")
    run("blood", "check", "--all-errors", cwd=source, env=env)
    if options.check:
        return
    ir = scratch / "ir"
    run("blood", "build", "ares.main", "--target", target, "--emit", "ir",
        "--release", "-o", ir, cwd=source, env=env)
    protect_ir(ir, options.sanitize)
    cc = ["zig", "cc", "-target", TARGETS[target]] if options.zig else [clang]
    if win and not options.zig:
        return msvc(options, scratch, cc, ir)
    includes = ["-I" + str(p.resolve()) for p in options.include]
    if options.libcrypto:
        if not options.libcrypto.is_file():
            raise SystemExit("Missing libcrypto")
        crypto = [options.libcrypto.resolve()]
    else:
        if options.zig:
            raise SystemExit("Use --libcrypto .../libcrypto.a and -I for the target headers")
        crypto = ["-lcrypto"]
    opt = ["-O2", "-ffunction-sections", "-fdata-sections", "-fno-ident",
           "-fvisibility=hidden", "-ffile-prefix-map=" + str(scratch) + "=.",
           "-ffile-prefix-map=" + str(ROOT) + "=."]
    if options.sanitize:
        opt += ["-fno-omit-frame-pointer", "-fsanitize=address,undefined", "-fno-sanitize-recover=all"]
    if not win:
        opt += ["-fPIE", "-fstack-clash-protection"]
    if target.endswith("x64"):
        opt += ["-mcpu=x86_64" if options.zig else "-march=x86-64"]
    files = sorted(ir.glob("*.ll"))
    if not files:
        raise SystemExit("No IR shards")
    files += [PORT / "ml_dsa.c", PORT / "integrity.c"]
    if win:
        files += [PORT / "windows" / name for name in ("console.c", "zone.c")]
    else:
        files += [PORT / "posix" / n for n in ("io.c", "crypto.c", "identity.c")]

    def compile_one(src):
        flags = ["-Wno-override-module", "-ffp-contract=off"] if src.suffix == ".ll" else [
            "-std=c17", "-Wall", "-Wextra", "-Werror", "-fstack-protector-strong", *includes]
        if src.suffix == ".c" and not win:
            flags += ["-D_FORTIFY_SOURCE=3"]
        if src.name == "integrity.c" and options.publisher_sha256:
            flags += ["-DARES_AUTHENTICODE=1"]
        obj = scratch / (src.name + ".o")
        run(*cc, *opt, *flags, "-c", src, "-o", obj)
        return obj

    with concurrent.futures.ThreadPoolExecutor(max_workers=options.jobs) as pool:
        objects = list(pool.map(compile_one, files))
    if win:
        link = ["-Wl,--subsystem," + ("windows" if options.gui else "console"),
                "-Wl,--stack,8388608", "-Wl,--dynamicbase", "-Wl,--nxcompat",
                "-Wl,--high-entropy-va",
                "-lkernel32", "-luser32", "-lshell32", "-lshlwapi", "-lcomdlg32", "-ladvapi32",
                "-lgdi32", "-lcomctl32", "-lbcrypt", "-lncrypt", "-lws2_32",
                "-lapi-ms-win-core-synch-l1-2-0", "-lcrypt32"]
        if options.publisher_sha256:
            link.append("-lwintrust")
        res = scratch / "Ares.res"
        run("zig", "rc", *([] if options.gui else ["/dARES_CLI"]), "/fo", res, "Ares.rc", cwd=ROOT)
        objects.append(res)
    else:
        link = ["-pie", "-Wl,-z,relro,-z,now,-z,noexecstack,--gc-sections", "-lpthread", "-ldl", "-lm"]
    exe = scratch / ("ares.exe" if win else "ares")
    if not options.sanitize:
        link += ["-s"]
    run(*cc, *opt, "-o", exe, *objects, *crypto, *link)
    return exe


def msvc(options, scratch, cc, ir):
    if not options.libcrypto:
        raise SystemExit("Pass the static OpenSSL library and -I for its headers")
    res = scratch / "Ares.res"
    run("rc.exe", "/nologo", *([] if options.gui else ["/dARES_CLI"]), "/fo", res, "Ares.rc", cwd=ROOT)
    files = sorted(ir.glob("*.ll"))
    if not files:
        raise SystemExit("No IR shards")
    run(*cc, "--target=x86_64-pc-windows-msvc", "-march=x86-64", "-O2", "-ffunction-sections",
        "-fdata-sections", "-c", "-Wno-override-module", *files, cwd=scratch)
    run(*cc, "--target=x86_64-pc-windows-msvc", "-O2", "-fstack-protector-strong",
        *["-I" + str(i.resolve()) for i in options.include],
        "-c", PORT / "ml_dsa.c", "-o", "pq.obj", cwd=scratch)
    for name in ("console", "zone"):
        run(*cc, "--target=x86_64-pc-windows-msvc", "-O2", "-fstack-protector-strong",
            "-c", PORT / "windows" / (name + ".c"), "-o", name + ".obj", cwd=scratch)
    run(*cc, "--target=x86_64-pc-windows-msvc", "-O2", "-fstack-protector-strong",
        *["-I" + str(i.resolve()) for i in options.include],
        *(["-DARES_AUTHENTICODE=1"] if options.publisher_sha256 else []),
        "-c", PORT / "integrity.c", "-o", "integrity.obj", cwd=scratch)
    exe = scratch / "ares.exe"
    run("lld-link", "/out:" + str(exe),
        "/subsystem:" + ("windows" if options.gui else "console") + ",10.0", "/entry:mainCRTStartup",
        "/opt:ref", "/opt:icf", "/stack:8388608", "/dynamicbase", "/highentropyva",
        "/nxcompat", "/cetcompat", "/brepro", "/manifest:no", *sorted(scratch.glob("*.obj")),
        *sorted(scratch.glob("*.o")), res, options.libcrypto.resolve(), "libcmt.lib", "libvcruntime.lib",
        "libucrt.lib", "kernel32.lib", "user32.lib", "shell32.lib", "shlwapi.lib", "comdlg32.lib",
        "advapi32.lib", "gdi32.lib", "comctl32.lib", "bcrypt.lib", "ncrypt.lib", "crypt32.lib",
        "synchronization.lib", "ws2_32.lib", *(["wintrust.lib"] if options.publisher_sha256 else []))
    return exe


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", choices=TARGETS, default=local_target())
    parser.add_argument("--gui", action="store_true")
    parser.add_argument("--zig", action="store_true", help="Use Zig cc to cross-link")
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--sanitize", action="store_true")
    parser.add_argument("-j", "--jobs", type=int, default=min(4, os.cpu_count() or 1))
    parser.add_argument("-I", "--include", action="append", type=Path, default=[])
    parser.add_argument("--libcrypto", type=Path)
    parser.add_argument("--publisher-sha256", help="Require Authenticode and this DER leaf SHA-256 on Windows")
    parser.add_argument("-o", "--out", type=Path)
    args = parser.parse_args()
    if args.publisher_sha256 is not None:
        if args.target != "windows-x64":
            parser.error("Use the publisher option with a Windows distribution entry point")
        try:
            publisher_pin(args.publisher_sha256)
        except ValueError as exc:
            parser.error(str(exc))
    if args.target not in TARGETS:
        parser.error("Specify --target for Linux or Windows")
    if args.sanitize and (args.zig or args.target.startswith("windows")):
        parser.error("Use native Clang with compiler-rt for sanitizers")
    if args.jobs < 1:
        parser.error("--jobs must be positive")
    name = "Ares.exe" if args.gui else ("ares-cli.exe" if args.target.startswith("windows") else "ares")
    out = (args.out or (ROOT / "build" / args.target / name)).absolute()
    out.parent.mkdir(parents=True, exist_ok=True)
    if not args.check and os.path.lexists(out):
        parser.error(f"Output exists: {out}")
    with tempfile.TemporaryDirectory(prefix="ares-build-", dir=out.parent) as tmp:
        exe = build(args, Path(tmp))
        if exe is not None:
            seal_image(exe, args.publisher_sha256)
            with exe.open("rb") as src, out.open("xb") as dst:
                shutil.copyfileobj(src, dst)
            out.chmod(0o755)
            print(hashlib.sha256(out.read_bytes()).hexdigest(), out)


if __name__ == "__main__":
    try:
        main()
    except subprocess.CalledProcessError as exc:
        sys.exit(f"Build stopped in {exc.cmd[0]} (exit {exc.returncode})")

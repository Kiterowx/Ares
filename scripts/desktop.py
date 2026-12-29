#!/usr/bin/env python3
"""Build the native Linux GTK desktop against the exact local Ares CLI."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import struct
import subprocess
import tempfile
from image_seal import seal_image, verify_image

ROOT = Path(__file__).resolve().parents[1]
DESK = ROOT / "platform" / "desktop"
LANGUAGES = "spanish english japanese portuguese chinese russian".split()


def png_icons(source="Ares.ico"):
    raw = (ROOT / source).read_bytes()
    for index in range(struct.unpack_from("<H", raw, 4)[0]):
        w, h, count, reserved, planes, depth, length, at = struct.unpack_from("<BBBBHHII", raw, 6 + index * 16)
        frame = raw[at:at + length]
        if w != h or len(frame) != length or not frame.startswith(b"\x89PNG\r\n\x1a\n"):
            raise ValueError("Invalid Ares.ico")
        yield w or 256, frame


def bytes_literal(data):
    return ",\n".join(",".join(map(str, data[i:i + 24])) for i in range(0, len(data), 24))


def sources(output, engine):
    extra = json.loads((DESK / "locales.json").read_text(encoding="utf8"))
    keys, rows = [], []
    for i, language in enumerate(LANGUAGES):
        text = (ROOT / (language + ".blood")).read_text(encoding="utf8")
        phrases = re.findall(r'^\s*\.(\w+)\s*=>\s*(".*")\s*$', text, re.M)
        messages = {name: json.loads(value) for name, value in phrases}
        if len(phrases) != len(messages) or set(messages).intersection(extra):
            raise ValueError("Duplicate phrases")
        for key, values in extra.items():
            if not re.fullmatch("[A-Za-z][A-Za-z0-9]*", key) or len(values) != 6 or not all(values):
                raise ValueError(key)
            messages[key] = values[i]
        if i == 0:
            keys = list(messages)
        if set(keys) != set(messages) or keys[0] != "Empty":
            raise ValueError(f"Invalid catalogue {language}")
        rows.append(",\n".join(json.dumps(messages[name], ensure_ascii=False) for name in keys))
    data = engine.read_bytes()
    verify_image(data)
    digest = hashlib.sha256(data).digest()
    enum = ",\n".join("MSG_" + k for k in keys)
    (output / "dictionary.h").write_text(
        "#pragma once\ntypedef enum {\n" + enum + ",\nMSG_COUNT\n} Message;\n"
        "#define ENGINE_SIZE " + str(len(data)) + "LL\nextern const unsigned char engine_hash[32];\n",
        encoding="utf8")
    icons = dict(png_icons())
    (output / "dictionary.c").write_text(
        '#include "desktop.h"\nconst char *const dictionary[6][MSG_COUNT] = {\n{'
        + "},\n{".join(rows) + "}\n};\n"
        + "const unsigned char engine_hash[32] = {" + bytes_literal(digest) + "};\n"
        + "const unsigned char shield_png[] = {" + bytes_literal(icons[128]) + "};\n"
        + "const size_t shield_size = sizeof shield_png;\n", encoding="utf8")
    art = "aplicar crear identidad guia aplicar-oro crear-oro identidad-oro guia-oro documento guardar escudo aviso Nombre clave correcto".split()
    with (output / "dictionary.c").open("a",encoding="utf8") as f:
        for i, name in enumerate(art):
            sizes = dict(png_icons("recursos/" + name + ".ico"))
            px = 171 if name == "Nombre" else 48
            data = sizes[min(sizes,key=lambda n:abs(n-px))]
            f.write(f"static const unsigned char image{i}[] = {{" + bytes_literal(data) + "};\n")
        f.write("const unsigned char *const art_png[] = {" + ",".join(f"image{i}" for i in range(len(art))) + "};\n")
        f.write("const size_t art_size[] = {" + ",".join(f"sizeof image{i}" for i in range(len(art))) + "};\n")
    print(f"{len(keys)} phrases x 6, engine SHA-256 {digest.hex()}", flush=True)


def build(opts, tmp):
    sources(tmp, opts.engine)
    cc = shlex.split(opts.cc)
    flags = ["-O2", "-g0", "-std=c17", "-Wall", "-Wextra", "-Werror", "-fstack-protector-strong",
             "-fPIE", "-fvisibility=hidden", "-ffile-prefix-map=" + str(ROOT) + "=.",
             "-I" + str(tmp), "-I" + str(DESK)]
    cfiles = [DESK / "desktop.c", tmp / "dictionary.c"]
    ui = tmp / "Ares"
    if opts.cflags is None or opts.libs is None:
        def pkg(option):
            return shlex.split(subprocess.check_output(["pkg-config", option, "gtk+-3.0"], text=True))
        cflags, libs = pkg("--cflags"), pkg("--libs")
    else:
        cflags, libs = shlex.split(opts.cflags), shlex.split(opts.libs)
    cfiles += [ROOT / "platform" / "integrity.c"]
    flags += ["-DARES_GTK=1", "-D_FORTIFY_SOURCE=3", "-fstack-clash-protection", "-pie",
              "-Wl,-z,relro,-z,now,-z,noexecstack", "-s"]
    subprocess.run([*cc, *flags, *cflags, *cfiles, DESK / "linux.c", *libs, "-o", ui], check=True)
    seal_image(ui)
    with ui.open("rb") as src, opts.out.open("xb") as dst:
        shutil.copyfileobj(src, dst)
    opts.out.chmod(0o755)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("engine", type=Path)
    parser.add_argument("-o", "--out", type=Path, required=True)
    parser.add_argument("--cc", default=os.getenv("CC", "cc"))
    parser.add_argument("--cflags")
    parser.add_argument("--libs")
    opts = parser.parse_args()
    if (opts.cflags is None) != (opts.libs is None):
        parser.error("Provide both --cflags and --libs or neither")
    if os.path.lexists(opts.out):
        parser.error("Output exists")
    if not opts.engine.is_file() or opts.engine.is_symlink():
        parser.error("Choose a regular, locally built Ares engine")
    opts.out.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="ares-ui-", dir=opts.out.parent.resolve()) as tmp:
        build(opts, Path(tmp))
    print(opts.out)

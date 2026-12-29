#!/usr/bin/env python3
"""Build one multilingual, offline per-user MSI from the two finished Windows binaries."""
import argparse
from pathlib import Path
import shutil
import subprocess
import tempfile
from image_seal import verify_image

ROOT = Path(__file__).resolve().parents[1]


def build(folder, wix, publisher=None):
    if (folder/"Ares.msi").exists():
        raise SystemExit("Ares.msi already exists")
    with tempfile.TemporaryDirectory(prefix="ares-wix-", dir=folder) as tmp:
        stage = Path(tmp)
        for name in ("Ares.exe", "ares-cli.exe"):
            if not (folder/name).is_file() or (folder/name).is_symlink():
                raise SystemExit(f"Missing binary {name}")
            shutil.copyfile(folder/name, stage/name)
            verify_image((stage/name).read_bytes(), publisher)
        for name in ("Ares.wxs", "Instalador.wxl", "THIRD-PARTY-NOTICES.txt", "Ares.ico", "recursos/Instalar.ico"):
            (stage/name).parent.mkdir(exist_ok=True)
            shutil.copyfile(ROOT/name, stage/name)
        subprocess.run([wix, "build", "-arch", "x64", "-b", ".", "-loc", "Instalador.wxl",
                        "-culture", "en-US", "-intermediatefolder", "wixinter", "-pdbtype", "none",
                        "Ares.wxs", "-o", "Ares.msi"], cwd=tmp, check=True)
        with (stage/"Ares.msi").open("rb") as src, (folder/"Ares.msi").open("xb") as dest:
            shutil.copyfileobj(src, dest)
    print(folder/"Ares.msi")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("folder", type=Path)
    p.add_argument("--wix", default="wix")
    p.add_argument("--publisher-sha256", help="For signed PE inputs, the DER leaf SHA-256 pinned at build time")
    args = p.parse_args()
    build(args.folder.resolve(strict=True), shutil.which(args.wix) or args.wix, args.publisher_sha256)

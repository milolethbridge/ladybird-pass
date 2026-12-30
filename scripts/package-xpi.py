#!/usr/bin/env python3
"""Package the extension/ directory into a WebExtension .xpi archive."""
import json
import os
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXT_DIR = os.path.join(ROOT, "extension")
DIST_DIR = os.path.join(ROOT, "dist")


def main():
    with open(os.path.join(EXT_DIR, "manifest.json"), "r", encoding="utf-8") as f:
        manifest = json.load(f)
    version = manifest.get("version", "1.0.0")
    os.makedirs(DIST_DIR, exist_ok=True)
    out_path = os.path.join(DIST_DIR, f"LadybirdPass-{version}.xpi")

    with zipfile.ZipFile(out_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for root, dirs, files in os.walk(EXT_DIR):
            dirs.sort()
            for fname in sorted(files):
                full = os.path.join(root, fname)
                rel = os.path.relpath(full, EXT_DIR).replace(os.sep, "/")
                zf.write(full, rel)

    print(f"Packaged {out_path} ({os.path.getsize(out_path)} bytes)")


if __name__ == "__main__":
    main()

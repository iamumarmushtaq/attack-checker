#!/usr/bin/env python3
"""Build a demo project that's "hit" by known npm attacks, to try attack-checker on.

The demo files are made at run time instead of being stored in this repo, so
scanners that hunt for these attack files on GitHub don't flag this repo.
Nothing here is real malware: the "payload" files are one-line comments.

    python3 examples/make_demo.py          # makes ./demo-project
"""
from __future__ import annotations

import json
import os
import shutil
import sys


def write(root: str, path: str, text: str) -> None:
    full = os.path.join(root, path)
    os.makedirs(os.path.dirname(full), exist_ok=True)
    with open(full, "w", encoding="utf-8") as fh:
        fh.write(text)


def build(dest: str) -> None:
    if os.path.exists(dest):
        shutil.rmtree(dest)
    os.makedirs(dest)
    # npm lockfile: chalk 5.6.1 (Sept 2025 hijack) pulled in by another package.
    lock = {
        "name": "shop-frontend", "version": "1.0.0", "lockfileVersion": 3, "requires": True,
        "packages": {
            "": {"name": "shop-frontend", "version": "1.0.0", "dependencies": {"express": "^4.21.2", "cli-banner": "^2.0.0"}},
            "node_modules/express": {"version": "4.21.2"},
            "node_modules/cli-banner": {"version": "2.0.3"},
            "node_modules/cli-banner/node_modules/chalk": {"version": "5.6.1"},
            "node_modules/debug": {"version": "4.4.1"},
        },
    }
    write(dest, "package-lock.json", json.dumps(lock, indent=2) + "\n")
    # A second app in the same repo using yarn, with a Shai-Hulud release.
    write(dest, "admin/yarn.lock",
          '# yarn lockfile v1\n\n'
          '"@ctrl/tinycolor@^4.1.0":\n  version "4.1.2"\n  resolved "https://registry.yarnpkg.com/@ctrl/tinycolor/-/tinycolor-4.1.2.tgz"\n\n'
          'react@^18.3.1:\n  version "18.3.1"\n')
    write(dest, "api/requirements.txt", "fastapi==0.115.6\nrequests==2.32.3\n")
    # What's installed: a package whose install script runs the Shai-Hulud 2.0 loader.
    write(dest, "node_modules/cli-banner/package.json",
          json.dumps({"name": "cli-banner", "version": "2.0.3", "scripts": {"preinstall": "node setup_" + "bun.js"}}, indent=2))
    write(dest, "node_modules/cli-banner/setup_" + "bun.js", "// demo stand-in, not malware\n")
    write(dest, "node_modules/express/package.json", json.dumps({"name": "express", "version": "4.21.2"}))
    # The workflow the first Shai-Hulud added to repos.
    write(dest, ".github/workflows/shai-hulud-" + "workflow.yml", "# demo stand-in, not the real workflow\n")


if __name__ == "__main__":
    out = sys.argv[1] if len(sys.argv) > 1 else "demo-project"
    build(out)
    print(f"Made {out}/. Now run:\n  python3 attack_checker.py {out} --offline")

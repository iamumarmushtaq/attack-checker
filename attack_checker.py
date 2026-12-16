#!/usr/bin/env python3
"""attack-checker: am I hit by the latest npm or PyPI supply-chain attack?

When a popular package gets hijacked (chalk/debug, the Shai-Hulud worm, and
many more), everyone asks the same thing: "is my project affected?" This
tool answers it for your whole project in one run:

  1. Reads your lockfiles (npm, yarn, pnpm, pip, Poetry, uv, Pipenv) and,
     if present, what's really installed in node_modules.
  2. Checks every exact version against known malicious releases:
     a built-in list of big attacks (works offline), plus the live OSV
     malicious-package database (thousands of entries) when online.
  3. Looks for the files these attacks leave behind (payload scripts by hash,
     worm workflows, install scripts that run them).
  4. Tells you what to do if you're hit.

It only reads files. It never runs or installs anything. The only network
call is one request to api.osv.dev with package names and versions (use
--offline to skip it). Standard library only, Python 3.10+.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import urllib.error
import urllib.request
import zipfile
from dataclasses import dataclass, field
from typing import Callable, Iterable

__version__ = "0.1.0"

KNOWN = json.loads(r"""
{
  "_about": "A small built-in list of big npm supply-chain attacks, so the tool works offline. The live OSV check covers thousands more. Each entry names its source.",
  "attacks": [
    {
      "id": "npm-chalk-debug-2025-09",
      "name": "chalk/debug hijack (crypto-stealer)",
      "date": "2025-09-08",
      "source": "https://www.stepsecurity.io/blog/20-popular-npm-packages-compromised-chalk-debug-strip-ansi-color-convert-wrap-ansi",
      "what_it_did": "Code that runs in web browsers and swaps crypto wallet addresses to steal payments.",
      "fix": "Pin each package to a version before or after the bad one, delete node_modules and reinstall. Rebuild and redeploy any web app built while the bad version was installed.",
      "ecosystem": "npm",
      "packages": {
        "ansi-styles": ["6.2.2"], "strip-ansi": ["7.1.1"], "ansi-regex": ["6.2.1"], "debug": ["4.4.2"],
        "color-convert": ["3.1.1"], "color-name": ["2.0.1"], "supports-color": ["10.2.1"], "chalk": ["5.6.1"],
        "wrap-ansi": ["9.0.1"], "slice-ansi": ["7.1.1"], "color": ["5.0.1"], "color-string": ["2.1.1"],
        "is-arrayish": ["0.3.3"], "simple-swizzle": ["0.2.3"], "supports-hyperlinks": ["4.1.1"],
        "has-ansi": ["6.0.1"], "chalk-template": ["1.1.1"], "backslash": ["0.2.1"]
      }
    },
    {
      "id": "npm-shai-hulud-2025-09",
      "name": "Shai-Hulud worm (first wave)",
      "date": "2025-09-15",
      "source": "https://www.stepsecurity.io/blog/ctrl-tinycolor-and-40-npm-packages-compromised",
      "what_it_did": "Ran at install time, stole npm, GitHub and cloud credentials, published them to a public GitHub repo named Shai-Hulud, and used stolen npm tokens to infect more packages.",
      "fix": "Remove the package, then treat every credential on that machine as stolen: npm tokens, GitHub tokens, SSH keys, cloud keys. Look for a repo named Shai-Hulud in your GitHub account and the workflow file .github/workflows/shai-hulud-workflow.yml in your repos.",
      "ecosystem": "npm",
      "packages": {
        "@ctrl/tinycolor": ["4.1.1", "4.1.2"],
        "ngx-bootstrap": ["18.1.4", "19.0.3", "19.0.4", "20.0.3", "20.0.4", "20.0.5"],
        "ng2-file-upload": ["7.0.2", "7.0.3", "8.0.1", "8.0.2", "8.0.3", "9.0.1"],
        "angulartics2": ["14.1.1", "14.1.2"],
        "ngx-toastr": ["19.0.1", "19.0.2"],
        "ngx-color": ["10.0.1", "10.0.2"],
        "koa2-swagger-ui": ["5.11.1", "5.11.2"],
        "eslint-config-crowdstrike": ["11.0.2", "11.0.3"],
        "@crowdstrike/commitlint": ["8.1.1", "8.1.2"],
        "@crowdstrike/foundry-js": ["0.19.1", "0.19.2"],
        "@nativescript-community/sqlite": ["3.5.2", "3.5.3", "3.5.4", "3.5.5"]
      }
    }
  ],
  "file_indicators": {
    "_source": "https://unit42.paloaltonetworks.com/npm-supply-chain-attack/ and https://www.sentinelone.com/blog/defending-against-sha1-hulud-the-second-coming/",
    "sha256": {
      "46faab8ab153fae6e80e7cca38eab363075bb524edd79e42269217a083628f09": "Shai-Hulud bundle.js (Sept 2025)",
      "62ee164b9b306250c1172583f138c9614139264f889fa99614903c12755468d0": "Shai-Hulud 2.0 bun_environment.js (Nov 2025)",
      "f099c5d9ec417d4445a0328ac0ada9cde79fc37410914103ae9c609cbc0ee068": "Shai-Hulud 2.0 bun_environment.js (Nov 2025)",
      "cbb9bc5a8496243e02f3cc080efbe3e4a1430ba0671f2e43a202bf45b05479cd": "Shai-Hulud 2.0 bun_environment.js (Nov 2025)",
      "a3894003ad1d293ba96d77881ccd2071446dc3f65f434669b49b3da92421901a": "Shai-Hulud 2.0 setup_bun.js (Nov 2025)"
    },
    "sha1": {
      "3d7570d14d34b0ba137d502f042b27b0f37a59fa": "Shai-Hulud 2.0 bun_environment.js (Nov 2025)",
      "d60ec97eea19fffb4809bc35b91033b52490ca11": "Shai-Hulud 2.0 bun_environment.js (Nov 2025)",
      "8de87cf4fbdd1b490991a1ceb9c1198013d268c2": "Shai-Hulud 2.0 bun_environment.js (Nov 2025)",
      "f37c6179739cf47e60280dd78cb1a86fd86a2dcf": "Shai-Hulud 2.0 bun_environment.js (Nov 2025)",
      "91429fbfef99fa52b6386d666e859707a07844b2": "Shai-Hulud 2.0 bun_environment.js (Nov 2025)",
      "ba08d2fcc6cd1c16e4022c5b7af092a4034ceedc": "Shai-Hulud 2.0 bun_environment.js (Nov 2025)"
    }
  }
}
""")

LOCKFILES = {"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml",
             "poetry.lock", "uv.lock", "Pipfile.lock"}
SKIP_DIRS = {".git", ".venv", "venv", "__pycache__", ".tox", "dist", "build", ".next", ".cache"}
OSV_BATCH = "https://api.osv.dev/v1/querybatch"
WORM_FILES = {"cloud.json", "contents.json", "environment.json", "truffleSecrets.json"}


@dataclass(frozen=True)
class Pkg:
    ecosystem: str  # "npm" or "PyPI"
    name: str
    version: str
    source: str


@dataclass
class Hit:
    kind: str            # "package" or "file"
    title: str
    detail: str
    where: list[str] = field(default_factory=list)
    attack: str = ""
    fix: str = ""
    source: str = ""


# --------------------------------------------------------------------------- lockfiles
def parse_package_lock(text: str, src: str) -> list[Pkg]:
    data = json.loads(text)
    out = []
    for path, meta in (data.get("packages") or {}).items():
        if not path or "node_modules/" not in path or not isinstance(meta, dict):
            continue
        if meta.get("link"):
            continue
        name = meta.get("name") or path.rsplit("node_modules/", 1)[1]
        if meta.get("version"):
            out.append(Pkg("npm", name, meta["version"], src))
    if not out:
        def walk(deps):
            for name, meta in (deps or {}).items():
                if isinstance(meta, dict) and meta.get("version"):
                    out.append(Pkg("npm", name, meta["version"], src))
                    walk(meta.get("dependencies"))
        walk(data.get("dependencies"))
    return out


def parse_yarn_lock(text: str, src: str) -> list[Pkg]:
    out, names = [], []
    for line in text.splitlines():
        if line and not line.startswith((" ", "#")) and line.rstrip().endswith(":"):
            names = []
            for spec in line.rstrip()[:-1].split(","):
                spec = spec.strip().strip('"')
                at = spec.find("@", 1)
                if at > 0:
                    names.append(spec[:at])
        else:
            m = re.match(r'^\s+version:?\s+"?([^"\s]+)"?', line)
            if m and names:
                for n in dict.fromkeys(names):
                    if not m.group(1).startswith("0.0.0-use.local"):
                        out.append(Pkg("npm", n, m.group(1), src))
                names = []
    return out


def parse_pnpm_lock(text: str, src: str) -> list[Pkg]:
    out, in_pkgs = [], False
    for line in text.splitlines():
        if re.match(r"^(packages|snapshots):\s*$", line):
            in_pkgs = True
            continue
        if re.match(r"^\S", line):
            in_pkgs = False
        if not in_pkgs:
            continue
        m = re.match(r"^  '?/?((?:@[^/@\s]+/)?[^/@\s(]+)[@/]([0-9][^():'\s]*)", line)
        if m:
            out.append(Pkg("npm", m.group(1), m.group(2), src))
    return list(dict.fromkeys(out))


def parse_toml_packages(text: str, src: str) -> list[Pkg]:
    """poetry.lock and uv.lock: [[package]] blocks with name and version."""
    out = []
    for block in re.split(r"^\[\[package\]\]\s*$", text, flags=re.M)[1:]:
        n = re.search(r'^name\s*=\s*"([^"]+)"', block, re.M)
        v = re.search(r'^version\s*=\s*"([^"]+)"', block, re.M)
        if n and v:
            out.append(Pkg("PyPI", normalize_py(n.group(1)), v.group(1), src))
    return out


def parse_pipfile_lock(text: str, src: str) -> list[Pkg]:
    data = json.loads(text)
    out = []
    for section in ("default", "develop"):
        for name, meta in (data.get(section) or {}).items():
            ver = (meta or {}).get("version", "")
            if ver.startswith("=="):
                out.append(Pkg("PyPI", normalize_py(name), ver[2:], src))
    return out


def parse_requirements(text: str, src: str) -> list[Pkg]:
    out = []
    for line in text.splitlines():
        m = re.match(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*===?\s*([^\s;#,]+)", line)
        if m:
            out.append(Pkg("PyPI", normalize_py(m.group(1)), m.group(2), src))
    return out


def normalize_py(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def parse_file(path: str, rel: str) -> list[Pkg]:
    base = os.path.basename(path)
    with open(path, encoding="utf-8", errors="replace") as fh:
        text = fh.read()
    if base in ("package-lock.json", "npm-shrinkwrap.json"):
        return parse_package_lock(text, rel)
    if base == "yarn.lock":
        return parse_yarn_lock(text, rel)
    if base == "pnpm-lock.yaml":
        return parse_pnpm_lock(text, rel)
    if base in ("poetry.lock", "uv.lock"):
        return parse_toml_packages(text, rel)
    if base == "Pipfile.lock":
        return parse_pipfile_lock(text, rel)
    if base.startswith("requirements") and base.endswith(".txt"):
        return parse_requirements(text, rel)
    return []


def installed_node_modules(nm: str, root: str) -> list[Pkg]:
    """Every package really installed under a node_modules folder (nested ones too)."""
    out = []
    for dirpath, dirnames, filenames in os.walk(nm):
        dirnames[:] = [d for d in dirnames if d not in (".bin", ".cache")]
        rel = os.path.relpath(dirpath, root).replace(os.sep, "/")
        if "package.json" not in filenames or not re.search(r"node_modules/(?:@[^/]+/)?[^/@]+$", rel):
            continue
        try:
            with open(os.path.join(dirpath, "package.json"), encoding="utf-8") as fh:
                meta = json.load(fh)
        except (OSError, ValueError):
            continue
        if meta.get("name") and meta.get("version"):
            out.append(Pkg("npm", meta["name"], meta["version"], rel))
    return out


def collect(root: str, include_node_modules: bool = True) -> tuple[list[Pkg], list[str]]:
    pkgs, files = [], []
    if os.path.isfile(root):
        return parse_file(root, os.path.basename(root)), [root]
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and d != "node_modules")
        for f in sorted(filenames):
            if f in LOCKFILES or (f.startswith("requirements") and f.endswith(".txt")):
                full = os.path.join(dirpath, f)
                rel = os.path.relpath(full, root)
                try:
                    pkgs += parse_file(full, rel)
                    files.append(rel)
                except (OSError, ValueError) as exc:
                    print(f"warning: couldn't read {rel}: {exc}", file=sys.stderr)
        nm = os.path.join(dirpath, "node_modules")
        if include_node_modules and os.path.isdir(nm):
            pkgs += installed_node_modules(nm, root)
            files.append(os.path.relpath(nm, root) + "/ (installed)")
    return pkgs, files


# --------------------------------------------------------------------------- checks
def check_builtin(pkgs: Iterable[Pkg], known: dict = KNOWN) -> list[Hit]:
    index = {}
    for atk in known["attacks"]:
        for name, versions in atk["packages"].items():
            for v in versions:
                index[(atk["ecosystem"], name, v)] = atk
    hits: dict[tuple, Hit] = {}
    for p in pkgs:
        atk = index.get((p.ecosystem, p.name, p.version))
        if atk:
            key = (p.name, p.version)
            h = hits.setdefault(key, Hit("package", f"{p.name}@{p.version}", f"malicious release from {atk['name']} ({atk['date']})",
                                         attack=atk["what_it_did"], fix=atk["fix"], source=atk["source"]))
            h.where.append(p.source)
    return list(hits.values())


def http_post_json(url: str, payload: dict, timeout: float = 30.0) -> dict:
    req = urllib.request.Request(url, data=json.dumps(payload).encode(), method="POST",
                                 headers={"Content-Type": "application/json",
                                          "User-Agent": f"attack-checker/{__version__}"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def check_osv_online(pkgs: list[Pkg], post: Callable = http_post_json) -> list[Hit]:
    uniq = list(dict.fromkeys((p.ecosystem, p.name, p.version) for p in pkgs))
    found: dict[tuple, list[str]] = {}
    for i in range(0, len(uniq), 1000):
        chunk = uniq[i:i + 1000]
        res = post(OSV_BATCH, {"queries": [{"package": {"ecosystem": e, "name": n}, "version": v} for e, n, v in chunk]})
        for (e, n, v), r in zip(chunk, res.get("results", [])):
            ids = [x["id"] for x in (r or {}).get("vulns", []) if x.get("id", "").startswith("MAL-")]
            if ids:
                found[(e, n, v)] = ids
    return _osv_hits(pkgs, found)


def load_osv_dump(path: str) -> dict[tuple, list[tuple[str, set | None]]]:
    """Index MAL- entries from an OSV export (a folder of .json files or an all.zip)."""
    index: dict[tuple, list] = {}

    def add(entry: dict):
        if not entry.get("id", "").startswith("MAL-"):
            return
        for aff in entry.get("affected", []):
            pk = aff.get("package", {})
            eco, name = pk.get("ecosystem"), pk.get("name")
            if eco not in ("npm", "PyPI") or not name:
                continue
            name = normalize_py(name) if eco == "PyPI" else name
            versions = set(aff.get("versions") or [])
            every = False
            for r in aff.get("ranges", []):
                events = r.get("events", [])
                if any(e.get("introduced") == "0" for e in events) and not any("fixed" in e or "last_affected" in e for e in events):
                    every = True
            index.setdefault((eco, name), []).append((entry["id"], None if every and not versions else versions))

    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as zf:
            for n in zf.namelist():
                if n.endswith(".json"):
                    add(json.loads(zf.read(n)))
    else:
        for dirpath, _, filenames in os.walk(path):
            for f in filenames:
                if f.endswith(".json"):
                    with open(os.path.join(dirpath, f), encoding="utf-8") as fh:
                        add(json.load(fh))
    return index


def check_osv_dump(pkgs: list[Pkg], index: dict) -> list[Hit]:
    found = {}
    for p in pkgs:
        for mal_id, versions in index.get((p.ecosystem, p.name), []):
            if versions is None or p.version in versions:
                found.setdefault((p.ecosystem, p.name, p.version), []).append(mal_id)
    return _osv_hits(pkgs, found)


def _osv_hits(pkgs: list[Pkg], found: dict) -> list[Hit]:
    hits = {}
    for p in pkgs:
        ids = found.get((p.ecosystem, p.name, p.version))
        if ids:
            h = hits.setdefault((p.ecosystem, p.name, p.version), Hit(
                "package", f"{p.name}@{p.version}", "listed as malicious in OSV: " + ", ".join(sorted(set(ids))),
                fix="Remove this version, reinstall from a clean version, and treat secrets on machines that installed it as stolen.",
                source="https://osv.dev/vulnerability/" + sorted(ids)[0]))
            h.where.append(p.source)
    return list(hits.values())


def file_hashes(path: str) -> tuple[str, str]:
    s256, s1 = hashlib.sha256(), hashlib.sha1()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            s256.update(chunk)
            s1.update(chunk)
    return s256.hexdigest(), s1.hexdigest()


def check_files(root: str, known: dict = KNOWN) -> list[Hit]:
    """Look for the files that the Shai-Hulud worms leave behind."""
    ind = known["file_indicators"]
    hits: list[Hit] = []
    if not os.path.isdir(root):
        return hits
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        rel_dir = os.path.relpath(dirpath, root)
        for f in filenames:
            full = os.path.join(dirpath, f)
            rel = os.path.normpath(os.path.join(rel_dir, f))
            if f in ("bundle.js", "setup_bun.js", "bun_environment.js"):
                try:
                    s256, s1 = file_hashes(full)
                except OSError:
                    continue
                label = ind["sha256"].get(s256) or ind["sha1"].get(s1)
                if label:
                    hits.append(Hit("file", f"known malware file: {f}", f"matches the hash of {label}", [rel],
                                    fix="Delete node_modules, remove the package that brought this file, and rotate every credential on this machine.",
                                    source=ind["_source"]))
                elif f == "bun_environment.js" and os.path.getsize(full) >= 9_437_184:
                    hits.append(Hit("file", "suspicious bun_environment.js", "very large file with the same name as the Shai-Hulud 2.0 payload", [rel]))
            if f == "package.json" and "node_modules" in rel.split(os.sep):
                try:
                    with open(full, encoding="utf-8") as fh:
                        scripts = (json.load(fh).get("scripts") or {})
                except (OSError, ValueError):
                    continue
                for hook in ("preinstall", "install", "postinstall"):
                    cmd = str(scripts.get(hook, ""))
                    if re.search(r"\bsetup_bun\.js\b|\bbun_environment\.js\b", cmd):
                        hits.append(Hit("file", "install script runs a Shai-Hulud 2.0 loader",
                                        f'{hook}: "{cmd[:80]}"', [rel],
                                        fix="Don't run npm install again until this package is removed. Rotate npm, GitHub and cloud credentials.",
                                        source=ind["_source"]))
            if rel_dir.replace(os.sep, "/").endswith(".github/workflows"):
                if f == "shai-hulud-workflow.yml":
                    hits.append(Hit("file", "Shai-Hulud worm workflow", "workflow the first Shai-Hulud added to steal repo secrets", [rel],
                                    fix="Delete the workflow, check the repo's Actions runs for secrets sent out, and rotate those secrets.",
                                    source="https://www.stepsecurity.io/blog/ctrl-tinycolor-and-40-npm-packages-compromised"))
                elif f in ("discussion.yaml", "discussion.yml"):
                    try:
                        with open(full, encoding="utf-8", errors="replace") as fh:
                            body = fh.read()
                    except OSError:
                        body = ""
                    if "self-hosted" in body or "SHA1HULUD" in body:
                        hits.append(Hit("file", "Shai-Hulud 2.0 backdoor workflow", "discussion.yaml that runs on a self-hosted runner", [rel],
                                        fix="Delete the workflow and remove any self-hosted runner named SHA1HULUD in Settings, then Actions, then Runners.",
                                        source=ind["_source"]))
        if WORM_FILES.issubset(set(filenames)):
            hits.append(Hit("file", "stolen-data files from Shai-Hulud 2.0",
                            "cloud.json, contents.json, environment.json and truffleSecrets.json together", [rel_dir],
                            fix="These hold secrets the worm collected. Rotate every credential they mention.", source=ind["_source"]))
    return hits


def check_home(home: str) -> list[Hit]:
    p = os.path.join(home, ".dev-env")
    if os.path.isdir(p) and any(os.path.exists(os.path.join(p, f)) for f in ("run.sh", "run.cmd", "config.sh", ".runner")):
        return [Hit("file", "possible Shai-Hulud 2.0 runner on this machine",
                    "a GitHub Actions runner in ~/.dev-env, where the worm installs one", [p],
                    fix="Stop and remove the runner, remove it from GitHub too, and rotate every credential on this machine.",
                    source=KNOWN["file_indicators"]["_source"])]
    return []


# --------------------------------------------------------------------------- report
def render(hits: list[Hit], pkgs: list[Pkg], files: list[str], osv_note: str) -> str:
    uniq = len({(p.ecosystem, p.name, p.version) for p in pkgs})
    lines = [f"Checked {uniq} package version(s) from {len(files)} file(s). {osv_note}"]
    if not hits:
        lines += ["", "CLEAN: no known malicious package versions or attack files found."]
        return "\n".join(lines)
    lines += ["", f"HIT: {len(hits)} problem(s) found.", ""]
    for n, h in enumerate(hits, 1):
        lines.append(f"{n}. {h.title}")
        lines.append(f"   {h.detail}")
        for w in h.where[:5]:
            lines.append(f"   in {w}")
        if len(h.where) > 5:
            lines.append(f"   ...and {len(h.where) - 5} more")
        if h.attack:
            lines.append(f"   what it did: {h.attack}")
        if h.fix:
            lines.append(f"   fix: {h.fix}")
        if h.source:
            lines.append(f"   source: {h.source}")
        lines.append("")
    lines.append("If anything ran on a machine with secrets on it, rotate those secrets first.")
    lines.append("leaked-key-fixer (github.com/iamumarmushtaq/leaked-key-fixer) gives revoke steps for each kind of key.")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="attack-checker",
                                 description="Check a project for known malicious npm and PyPI package versions and the files attacks leave behind.")
    ap.add_argument("paths", nargs="*", default=["."], help="project folders or lockfiles (default: current folder)")
    ap.add_argument("--offline", action="store_true", help="don't ask OSV; use only the built-in attack list")
    ap.add_argument("--osv-file", metavar="PATH", help="an OSV export (folder or all.zip) to check against offline")
    ap.add_argument("--no-node-modules", action="store_true", help="skip what's installed in node_modules")
    ap.add_argument("--home", action="store_true", help="also check your home folder for the Shai-Hulud 2.0 runner")
    ap.add_argument("--json", action="store_true", help="print JSON")
    ap.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    a = ap.parse_args(argv)
    pkgs, files, hits = [], [], []
    for p in a.paths:
        if not os.path.exists(p):
            print(f"error: {p} doesn't exist", file=sys.stderr)
            return 2
        got, f = collect(p, not a.no_node_modules)
        pkgs += got
        files += f
        hits += check_files(p)
    if a.home:
        hits += check_home(os.path.expanduser("~"))
    hits = check_builtin(pkgs) + hits
    seen = {h.title for h in hits}
    osv_note = "Built-in attack list only (offline)."
    if a.osv_file:
        extra = check_osv_dump(pkgs, load_osv_dump(a.osv_file))
        hits += [h for h in extra if h.title not in seen]
        osv_note = f"Also checked the OSV export at {a.osv_file}."
    elif not a.offline and pkgs:
        try:
            extra = check_osv_online(pkgs)
            hits += [h for h in extra if h.title not in seen]
            osv_note = "Also checked the live OSV malicious-package database."
        except (urllib.error.URLError, OSError, ValueError) as exc:
            osv_note = f"Couldn't reach OSV ({exc}); used the built-in attack list only."
    if a.json:
        print(json.dumps({"version": __version__, "files": files,
                          "packages_checked": len({(p.ecosystem, p.name, p.version) for p in pkgs}),
                          "osv": osv_note, "hit": bool(hits),
                          "hits": [h.__dict__ for h in hits]}, indent=2))
    else:
        print(render(hits, pkgs, files, osv_note))
    return 1 if hits else 0


if __name__ == "__main__":
    sys.exit(main())

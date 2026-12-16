import copy
import hashlib
import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "examples"))

import attack_checker as ac  # noqa: E402
import make_demo  # noqa: E402


def names(pkgs):
    return sorted((p.name, p.version) for p in pkgs)


def write(root, path, text):
    full = os.path.join(root, path)
    os.makedirs(os.path.dirname(full), exist_ok=True)
    with open(full, "w", encoding="utf-8") as fh:
        fh.write(text)


class ParserTests(unittest.TestCase):
    def test_package_lock_v3_nested_and_links(self):
        lock = {"packages": {"": {"name": "app"}, "node_modules/a": {"version": "1.0.0"},
                             "node_modules/a/node_modules/@s/b": {"version": "2.0.0"},
                             "node_modules/local": {"link": True, "resolved": "../local"}}}
        self.assertEqual(names(ac.parse_package_lock(json.dumps(lock), "x")), [("@s/b", "2.0.0"), ("a", "1.0.0")])

    def test_package_lock_v1(self):
        lock = {"lockfileVersion": 1, "dependencies": {"a": {"version": "1.0.0", "dependencies": {"b": {"version": "3.1.0"}}}}}
        self.assertEqual(names(ac.parse_package_lock(json.dumps(lock), "x")), [("a", "1.0.0"), ("b", "3.1.0")])

    def test_yarn_v1(self):
        text = '"@ctrl/tinycolor@^4.1.0", "@ctrl/tinycolor@^4.1.1":\n  version "4.1.2"\n\nreact@^18:\n  version "18.3.1"\n'
        self.assertEqual(names(ac.parse_yarn_lock(text, "x")), [("@ctrl/tinycolor", "4.1.2"), ("react", "18.3.1")])

    def test_yarn_berry(self):
        text = '__metadata:\n  version: 8\n\n"chalk@npm:^5.6.0":\n  version: 5.6.1\n  resolution: "chalk@npm:5.6.1"\n\n"app@workspace:.":\n  version: 0.0.0-use.local\n'
        self.assertEqual(names(ac.parse_yarn_lock(text, "x")), [("chalk", "5.6.1")])

    def test_pnpm_v6_and_v9(self):
        v6 = "lockfileVersion: '6.0'\npackages:\n\n  /debug@4.4.2:\n    resolution: {integrity: x}\n  /@ctrl/tinycolor@4.1.1(react@18.0.0):\n    dev: false\n"
        v9 = "lockfileVersion: '9.0'\npackages:\n\n  debug@4.4.2:\n    resolution: {integrity: x}\n\n  '@ctrl/tinycolor@4.1.1':\n    resolution: {integrity: y}\nsnapshots:\n\n  debug@4.4.2: {}\n"
        self.assertEqual(names(ac.parse_pnpm_lock(v6, "x")), [("@ctrl/tinycolor", "4.1.1"), ("debug", "4.4.2")])
        self.assertEqual(names(ac.parse_pnpm_lock(v9, "x")), [("@ctrl/tinycolor", "4.1.1"), ("debug", "4.4.2")])

    def test_poetry_and_uv(self):
        text = '[[package]]\nname = "Requests"\nversion = "2.32.3"\n\n[[package]]\nname = "typing_extensions"\nversion = "4.12.2"\n'
        self.assertEqual(names(ac.parse_toml_packages(text, "x")), [("requests", "2.32.3"), ("typing-extensions", "4.12.2")])

    def test_pipfile_lock(self):
        data = {"default": {"flask": {"version": "==3.0.0"}}, "develop": {"pytest": {"version": "==8.0.0"}, "x": {}}}
        self.assertEqual(names(ac.parse_pipfile_lock(json.dumps(data), "x")), [("flask", "3.0.0"), ("pytest", "8.0.0")])

    def test_requirements_only_pinned(self):
        text = "flask==3.0.0\nrequests>=2\nrich[jupyter]==13.7.1 ; python_version>'3.8'\n# x==1\n"
        self.assertEqual(names(ac.parse_requirements(text, "x")), [("flask", "3.0.0"), ("rich", "13.7.1")])


class CheckTests(unittest.TestCase):
    def test_builtin_hit_and_clean(self):
        pkgs = [ac.Pkg("npm", "chalk", "5.6.1", "a"), ac.Pkg("npm", "chalk", "5.6.1", "b"),
                ac.Pkg("npm", "chalk", "5.6.2", "c"), ac.Pkg("PyPI", "chalk", "5.6.1", "d")]
        hits = ac.check_builtin(pkgs)
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].where, ["a", "b"])

    def test_every_builtin_entry_has_source(self):
        for atk in ac.KNOWN["attacks"]:
            self.assertTrue(atk["source"].startswith("https://"))
            self.assertTrue(atk["packages"])

    def test_osv_online_only_malicious(self):
        sent = {}

        def fake_post(url, payload):
            sent["n"] = len(payload["queries"])
            return {"results": [{"vulns": [{"id": "MAL-2025-1"}, {"id": "GHSA-xxxx"}]}, {"vulns": [{"id": "GHSA-yyyy"}]}, {}]}

        pkgs = [ac.Pkg("npm", "bad", "1.0.0", "l"), ac.Pkg("npm", "vuln", "1.0.0", "l"), ac.Pkg("PyPI", "ok", "1.0", "r")]
        hits = ac.check_osv_online(pkgs, post=fake_post)
        self.assertEqual(sent["n"], 3)
        self.assertEqual([h.title for h in hits], ["bad@1.0.0"])
        self.assertIn("MAL-2025-1", hits[0].detail)

    def test_osv_dump(self):
        with tempfile.TemporaryDirectory() as tmp:
            entries = [
                {"id": "MAL-1", "affected": [{"package": {"ecosystem": "npm", "name": "evil"}, "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}]}]},
                {"id": "MAL-2", "affected": [{"package": {"ecosystem": "npm", "name": "half"}, "versions": ["2.0.1"]}]},
                {"id": "GHSA-3", "affected": [{"package": {"ecosystem": "npm", "name": "vuln"}, "versions": ["1.0.0"]}]},
                {"id": "MAL-4", "affected": [{"package": {"ecosystem": "PyPI", "name": "Bad_Lib"}, "versions": ["0.1"]}]},
            ]
            for e in entries:
                write(tmp, e["id"] + ".json", json.dumps(e))
            idx = ac.load_osv_dump(tmp)
        pkgs = [ac.Pkg("npm", "evil", "9.9.9", "l"), ac.Pkg("npm", "half", "2.0.0", "l"), ac.Pkg("npm", "half", "2.0.1", "l"),
                ac.Pkg("npm", "vuln", "1.0.0", "l"), ac.Pkg("PyPI", "bad-lib", "0.1", "r")]
        self.assertEqual(sorted(h.title for h in ac.check_osv_dump(pkgs, idx)), ["bad-lib@0.1", "evil@9.9.9", "half@2.0.1"])


class FileIndicatorTests(unittest.TestCase):
    def test_hash_match(self):
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "node_modules/x/bundle.js", "pretend payload\n")
            digest = hashlib.sha256(b"pretend payload\n").hexdigest()
            known = copy.deepcopy(ac.KNOWN)
            known["file_indicators"]["sha256"][digest] = "test payload"
            hits = ac.check_files(tmp, known)
            self.assertEqual(len(hits), 1)
            self.assertIn("test payload", hits[0].detail)
            self.assertEqual(ac.check_files(tmp), [])  # a normal bundle.js isn't flagged

    def test_discussion_workflow_needs_self_hosted(self):
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, ".github/workflows/discussion.yaml", "on: discussion\njobs:\n  a:\n    runs-on: ubuntu-latest\n")
            self.assertEqual(ac.check_files(tmp), [])
            write(tmp, ".github/workflows/discussion.yaml", "on: discussion\njobs:\n  a:\n    runs-on: self-hosted\n")
            self.assertEqual(len(ac.check_files(tmp)), 1)

    def test_stolen_data_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            for f in ac.WORM_FILES:
                write(tmp, "dump/" + f, "{}")
            self.assertEqual([h.title for h in ac.check_files(tmp)], ["stolen-data files from Shai-Hulud 2.0"])

    def test_home_runner(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(ac.check_home(tmp), [])
            write(tmp, ".dev-env/run.sh", "#!/bin/sh\n")
            self.assertEqual(len(ac.check_home(tmp)), 1)


class CliTests(unittest.TestCase):
    def run_cli(self, *args):
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = ac.main(list(args))
        return code, buf.getvalue()

    def test_demo_project(self):
        with tempfile.TemporaryDirectory() as tmp:
            demo = os.path.join(tmp, "demo")
            make_demo.build(demo)
            code, out = self.run_cli(demo, "--offline")
        self.assertEqual(code, 1)
        self.assertIn("HIT: 4 problem(s)", out)
        for s in ("chalk@5.6.1", "@ctrl/tinycolor@4.1.2", "shai-hulud-workflow.yml", "setup_bun.js"):
            self.assertIn(s, out)

    def test_clean_project(self):
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "requirements.txt", "flask==3.0.0\n")
            code, out = self.run_cli(tmp, "--offline")
        self.assertEqual(code, 0)
        self.assertIn("CLEAN", out)

    def test_online_failure_falls_back(self):
        orig = ac.http_post_json

        def boom(url, payload, timeout=30.0):
            raise OSError("no network")

        ac.http_post_json = boom
        try:
            with tempfile.TemporaryDirectory() as tmp:
                write(tmp, "requirements.txt", "flask==3.0.0\n")
                code, out = self.run_cli(tmp)
        finally:
            ac.http_post_json = orig
        self.assertEqual(code, 0)
        self.assertIn("Couldn't reach OSV", out)

    def test_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "package-lock.json", json.dumps({"packages": {"node_modules/debug": {"version": "4.4.2"}}}))
            code, out = self.run_cli(tmp, "--offline", "--json")
        data = json.loads(out)
        self.assertTrue(data["hit"])
        self.assertEqual(data["hits"][0]["title"], "debug@4.4.2")

    def test_missing_path(self):
        import contextlib
        with contextlib.redirect_stderr(io.StringIO()):
            code, _ = self.run_cli("nope-not-here")
        self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()

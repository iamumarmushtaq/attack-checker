# attack-checker

[![CI](https://github.com/iamumarmushtaq/attack-checker/actions/workflows/ci.yml/badge.svg)](https://github.com/iamumarmushtaq/attack-checker/actions/workflows/ci.yml) [![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/iamumarmushtaq/attack-checker/badge)](https://scorecard.dev/viewer/?uri=github.com/iamumarmushtaq/attack-checker) ![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white) ![Dependencies: none](https://img.shields.io/badge/dependencies-none-brightgreen) [![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

**Am I hit? One command to check a project for hijacked npm and PyPI packages.**

Every few weeks a popular package gets hijacked. In September 2025 attackers took over chalk, debug and 16 other npm packages with billions of weekly downloads. A week later the Shai-Hulud worm started stealing developers' tokens and using them to infect more packages, and a second wave hit in November. Each time, security companies publish a list, and someone writes a one-off script that only checks that one attack.

This is one tool for all of them. It:

1. reads every lockfile in your project (npm, yarn, pnpm, pip, Poetry, uv, Pipenv) and what's really installed in `node_modules`
2. checks each exact version against known malicious releases: a built-in list of the big attacks (works offline), plus the live [OSV](https://osv.dev) malicious-package database, which covers thousands more
3. looks for the files these attacks leave behind: payload scripts (matched by hash), install scripts that run them, and the worm's GitHub workflows
4. tells you what each attack did and what to do now

It only reads files. It never installs or runs anything.

## Run

No install, no third-party packages. Python 3.10 or newer.

Try it on a demo project that's "hit" (the demo is made on your machine, nothing in it is real malware):

```bash
python3 examples/make_demo.py
python3 attack_checker.py demo-project --offline
```

On your own project:

```bash
python3 attack_checker.py                    # current folder, built-in list + live OSV check
python3 attack_checker.py ~/code             # every project under a folder
python3 attack_checker.py --offline          # no network, built-in list only
python3 attack_checker.py --osv-file npm-all.zip   # offline, against a downloaded OSV export
python3 attack_checker.py --home             # also look for the Shai-Hulud 2.0 runner in your home folder
python3 attack_checker.py --json
```

Or install it as a command with `pip install git+https://github.com/iamumarmushtaq/attack-checker` and run `attack-checker`.

## Sample output

```console
$ python3 attack_checker.py demo-project --offline
Checked 8 package version(s) from 4 file(s). Built-in attack list only (offline).

HIT: 4 problem(s) found.

1. chalk@5.6.1
   malicious release from chalk/debug hijack (crypto-stealer) (2025-09-08)
   in package-lock.json
   what it did: Code that runs in web browsers and swaps crypto wallet addresses to steal payments.
   fix: Pin each package to a version before or after the bad one, delete node_modules and reinstall. Rebuild and redeploy any web app built while the bad version was installed.
   source: https://www.stepsecurity.io/blog/20-popular-npm-packages-compromised-chalk-debug-strip-ansi-color-convert-wrap-ansi

2. @ctrl/tinycolor@4.1.2
   malicious release from Shai-Hulud worm (first wave) (2025-09-15)
   in admin/yarn.lock
   what it did: Ran at install time, stole npm, GitHub and cloud credentials, published them to a public GitHub repo named Shai-Hulud, and used stolen npm tokens to infect more packages.
   fix: Remove the package, then treat every credential on that machine as stolen: npm tokens, GitHub tokens, SSH keys, cloud keys. Look for a repo named Shai-Hulud in your GitHub account and the workflow file .github/workflows/shai-hulud-workflow.yml in your repos.
   source: https://www.stepsecurity.io/blog/ctrl-tinycolor-and-40-npm-packages-compromised

3. Shai-Hulud worm workflow
   workflow the first Shai-Hulud added to steal repo secrets
   in .github/workflows/shai-hulud-workflow.yml
   fix: Delete the workflow, check the repo's Actions runs for secrets sent out, and rotate those secrets.
   source: https://www.stepsecurity.io/blog/ctrl-tinycolor-and-40-npm-packages-compromised

4. install script runs a Shai-Hulud 2.0 loader
   preinstall: "node setup_bun.js"
   in node_modules/cli-banner/package.json
   fix: Don't run npm install again until this package is removed. Rotate npm, GitHub and cloud credentials.
   source: https://unit42.paloaltonetworks.com/npm-supply-chain-attack/ and https://www.sentinelone.com/blog/defending-against-sha1-hulud-the-second-coming/

If anything ran on a machine with secrets on it, rotate those secrets first.
leaked-key-fixer (github.com/iamumarmushtaq/leaked-key-fixer) gives revoke steps for each kind of key.
```

## What it reads

| File | Ecosystem |
|---|---|
| `package-lock.json`, `npm-shrinkwrap.json` (all versions) | npm |
| `yarn.lock` (classic and Berry) | npm |
| `pnpm-lock.yaml` (v6 to v9) | npm |
| `node_modules/**/package.json` (what's really installed) | npm |
| `poetry.lock`, `uv.lock`, `Pipfile.lock` | PyPI |
| `requirements*.txt` (only exact `==` pins) | PyPI |

## What it checks

- **Built-in list:** the September 2025 chalk/debug hijack and the first Shai-Hulud wave, with the source for every entry. It's small on purpose and works with no network.
- **Live OSV database:** every package version is sent in one request to `api.osv.dev`. Only entries marked malicious (`MAL-` IDs) count. Normal security bugs are out of scope here; use an audit tool for those.
- **Files left behind:** `bundle.js`, `setup_bun.js` and `bun_environment.js` matching published malware hashes, install scripts that run the Shai-Hulud 2.0 loader, `.github/workflows/shai-hulud-workflow.yml`, a `discussion.yaml` workflow on a self-hosted runner, and the worm's stolen-data files.

Only names and versions are sent to OSV. Use `--offline` to send nothing at all.

## If you're hit

Rotate secrets first. If a malicious version was installed on a laptop or a CI runner, assume every token on it was stolen: npm, GitHub, cloud keys, SSH keys. [leaked-key-fixer](https://github.com/iamumarmushtaq/leaked-key-fixer) gives the revoke steps for each kind of key. Then remove the bad version, delete `node_modules`, and reinstall.

## Use it in CI

```yaml
- run: python3 attack_checker.py
```

The step fails if anything is found.

## Exit codes

- `0`: clean
- `1`: a malicious version or an attack file was found
- `2`: a path doesn't exist

## Sources

- [StepSecurity: 20 popular npm packages compromised (chalk, debug and more)](https://www.stepsecurity.io/blog/20-popular-npm-packages-compromised-chalk-debug-strip-ansi-color-convert-wrap-ansi)
- [StepSecurity: @ctrl/tinycolor and 40+ packages compromised (Shai-Hulud)](https://www.stepsecurity.io/blog/ctrl-tinycolor-and-40-npm-packages-compromised)
- [Unit 42: npm supply chain attack](https://unit42.paloaltonetworks.com/npm-supply-chain-attack/)
- [SentinelOne: Defending against Sha1-Hulud, the Second Coming](https://www.sentinelone.com/blog/defending-against-sha1-hulud-the-second-coming/)

## Tests

```bash
python3 -m unittest discover -s tests
```

## License

MIT. See [LICENSE](LICENSE).

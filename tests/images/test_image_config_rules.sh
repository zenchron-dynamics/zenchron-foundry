#!/usr/bin/env bash
# =============================================================================
# tests/images/test_image_config_rules.sh
# Offline rules from the 2026-12-23 review. Each one names a defect that reached
# master with every gate green. Discovered by tests/run-all.sh.
# Usage: test_image_config_rules.sh [ROOT]   (ROOT defaults to this repository)
# =============================================================================
set -uo pipefail
cd "${1:-$(dirname "$0")/../..}" || exit 1

python3 - <<'PY'
import glob, re, sys, yaml

bad = {}
def fail(rule, msg):
    bad.setdefault(rule, []).append(msg)

def text(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()

def found(pattern):
    paths = sorted(glob.glob(pattern, recursive=True))
    if not paths:
        sys.exit("REFUSE: nothing matches %s; an empty scan is not a pass" % pattern)
    return paths

RULES = {
    "R1": "production base digests are the ones in config/base-images.env",
    "R2": "a workflow step that reads rc=$? turns errexit off first (GitHub runs bash -e)",
    "R3": "PHP_* settings in compose files are read by an image ini or pool file",
    "R4": "one-off jobs start after the `php` entrypoint; app commands never run on a bare base",
    "R5": "session.save_path is /tmp itself; nothing creates a directory inside a fresh tmpfs",
    "R6": "the php-fpm healthcheck gets an answer from a worker, not just a TCP connect",
}

# R1. PHP 8.5 is the experimental cohort and is not in the inventory by design.
approved = set(re.findall(r'^\w+_VERSION="([^"]+)"', text("config/base-images.env"), re.M))
for path in found("images/**/Dockerfile"):
    if "/8.5/" in path:
        continue
    for ref in re.findall(r'^ARG \w+_BASE="?([^"\s]+)', text(path), re.M):
        if ref not in approved:
            fail("R1", "%s: %s" % (path, ref))

# R2
for path in found(".github/workflows/*.yml"):
    for job in (yaml.safe_load(text(path)).get("jobs") or {}).values():
        for step in job.get("steps") or []:
            code = re.sub(r"^\s*#.*$", "", step.get("run") or "", flags=re.M)
            hit = re.search(r"^\s*rc=\$\?", code, re.M)
            if hit and not re.search(r"\bset \+e\b", code[:hit.start()]):
                fail("R2", "%s: step '%s'" % (path, step.get("name")))

# R3, R4
ini = "".join(text(p) for pat in ("ini", "conf") for p in glob.glob("images/php-*/*/*." + pat))
for path in found("profiles/*.yml") + found("examples/*/compose*.yml"):
    for name, svc in (yaml.safe_load(text(path)).get("services") or {}).items():
        env = svc.get("environment") or {}
        keys = env if isinstance(env, dict) else [e.split("=")[0] for e in env]
        for key in keys:
            if key.startswith("PHP_") and "${" + key not in ini:
                fail("R3", "%s: %s sets %s, which nothing reads" % (path, name, key))
        cmd = svc.get("command") or []
        first = cmd.split()[0] if isinstance(cmd, str) and cmd else (cmd or [""])[0]
        cli = "/php-cli" in svc.get("image", "") or name in ("php-cli", "migrate")
        if cli and "entrypoint" not in svc and first == "php":
            fail("R4", "%s: %s runs `php php ...`" % (path, name))
        bare = "ghcr.io/zenchron-dynamics/php-" in svc.get("image", "") and "build" not in svc
        if bare and re.search(r"artisan|bin/console", str(cmd)):
            fail("R4", "%s: %s runs app code on a base image that has none" % (path, name))

# R5, R6 skip PHP 8.5: its recorded evidence is bound to the exact build context,
# so those files may change only together with a rebuild of that cohort.
for path in found("images/php-*/8.[34]/*.ini"):
    for value in re.findall(r'^session\.save_path\s*=\s*"?([^"\s;]+)', text(path), re.M):
        if value.startswith("/tmp/"):
            fail("R5", "%s: %s" % (path, value))

for path in found("images/php-fpm/8.[34]/docker-healthcheck.sh"):
    code = re.sub(r"^\s*#.*$", "", text(path), flags=re.M)
    if "fpm-ping" not in code:
        fail("R6", path)

for rule, title in RULES.items():
    print("%s - %s %s" % ("FAIL" if rule in bad else "ok  ", rule, title))
    for msg in bad.get(rule, []):
        print("         " + msg)
sys.exit(1 if bad else 0)
PY

#!/usr/bin/env python3
"""Check Compose interpolation/merging without building or starting containers."""
import json
import os
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parent.parent
SECRET = "0123456789abcdef0123456789abcdef"  # test fixture, not a deployment secret


def config(dev=None, secret=SECRET, tls=False, env_file="/dev/null", internal="https://idp.example.test"):
    env = dict(os.environ)
    for name in ("KEYSTONE_DEV", "DEMO_CLIENT_SECRET", "IDP_INTERNAL_URL"):
        env.pop(name, None)
    if dev is not None:
        env["KEYSTONE_DEV"] = dev
    if secret is not None:
        env["DEMO_CLIENT_SECRET"] = secret
    if tls and internal is not None:
        env["IDP_INTERNAL_URL"] = internal
    command = ["docker", "compose", "--env-file", env_file, "-f", str(ROOT / "docker-compose.yml")]
    if tls:
        command += ["-f", str(ROOT / "docker-compose.tls.yml")]
    return subprocess.run(command + ["config", "--format", "json"], env=env, cwd=ROOT,
                          text=True, capture_output=True, check=False)


checks = 0
for tls in (False, True):
    for secret in (None, ""):
        result = config(dev="1", secret=secret, tls=tls)
        assert result.returncode != 0, "missing/empty client secret must stop Compose"
        assert "DEMO_CLIENT_SECRET" in result.stderr
        checks += 1

for dev in (None, "", "0", "1", "true"):
    result = config(dev=dev)
    assert result.returncode == 0, result.stderr
    services = json.loads(result.stdout)["services"]
    for name, field in (("idp", "DEMO_CLIENT_SECRET"), ("demo-app", "CLIENT_SECRET")):
        assert services[name]["environment"]["KEYSTONE_DEV"] == (dev or "0")
        assert services[name]["environment"][field] == SECRET
    checks += 1

for dev in ("1", "true", ""):
    result = config(dev=dev, tls=True)
    assert result.returncode == 0, result.stderr
    services = json.loads(result.stdout)["services"]
    for name in ("idp", "demo-app"):
        assert services[name]["environment"]["KEYSTONE_DEV"] == "0", "TLS must force production"
    assert services["demo-app"]["environment"]["IDP_INTERNAL_URL"] == "https://idp.example.test"
    checks += 1

result = config(tls=True, internal=None)
assert result.returncode != 0, "TLS requires an explicit reachable HTTPS back channel"
assert "IDP_INTERNAL_URL" in result.stderr
checks += 1

result = config(secret=None, env_file=str(ROOT / ".env.example"))
assert result.returncode == 0, result.stderr
services = json.loads(result.stdout)["services"]
for name, field in (("idp", "DEMO_CLIENT_SECRET"), ("demo-app", "CLIENT_SECRET")):
    assert services[name]["environment"]["KEYSTONE_DEV"] == "1"
    assert services[name]["environment"][field] == "local-demo-secret"
checks += 1
print(f"{checks} Compose production/dev/TLS checks passed (no containers started)")

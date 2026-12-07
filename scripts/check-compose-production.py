#!/usr/bin/env python3
"""Check Compose interpolation/merging without building or starting containers."""
import copy
import ipaddress
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time
import urllib.request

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

# #84: the TLS profile trusts X-Forwarded-For from Caddy only.
result = config(tls=True)
assert result.returncode == 0, result.stderr
merged = json.loads(result.stdout)
services = merged["services"]


def edge_problem(merged):
    """Why the edge network could let a non-proxy hold caddy's trusted IP, or None."""
    services = merged["services"]
    caddy_nets = services["caddy"].get("networks") or {}
    if list(caddy_nets) != ["edge"]:
        return f"caddy must sit only on the edge network: {caddy_nets}"
    caddy_ip = ipaddress.ip_address(caddy_nets["edge"]["ipv4_address"])
    ipam = merged["networks"]["edge"]["ipam"].get("config") or []
    if len(ipam) != 1:
        return f"edge must have exactly one IPAM pool: {ipam}"
    subnet = ipaddress.ip_network(ipam[0]["subnet"])
    if "ip_range" not in ipam[0]:
        return "edge needs an ip_range so a dynamic address cannot be caddy's"
    dynamic = ipaddress.ip_network(ipam[0]["ip_range"])
    if not dynamic.subnet_of(subnet):
        return "edge ip_range must be inside its subnet"
    if caddy_ip not in subnet:
        return "caddy's address must be inside the edge subnet"
    if caddy_ip in dynamic:
        return "caddy's address must be outside ip_range (the dynamic pool)"
    for name, svc in services.items():
        if name == "caddy":
            continue
        # Other services on edge are left to dynamic assignment (from
        # ip_range); a static address on any network must not be caddy's.
        for net_name, net_cfg in (svc.get("networks") or {}).items():
            static = (net_cfg or {}).get("ipv4_address")
            if static is not None and ipaddress.ip_address(static) == caddy_ip:
                return f"{name} claims caddy's address {caddy_ip} on {net_name}"
    return None


problem = edge_problem(merged)
assert problem is None, problem
caddy_ip = ipaddress.ip_address(services["caddy"]["networks"]["edge"]["ipv4_address"])
checks += 1

# The check itself catches the race Slate found and its variants.
for label, mutate in (
    ("no ip_range", lambda m: m["networks"]["edge"]["ipam"]["config"][0].pop("ip_range")),
    ("caddy inside ip_range", lambda m: m["networks"]["edge"]["ipam"]["config"][0]
        .update(ip_range="172.30.84.0/25")),
    ("demo-app takes caddy's IP", lambda m: m["services"]["demo-app"]["networks"]
        .update(edge={"ipv4_address": str(caddy_ip)})),
    ("idp takes caddy's IP", lambda m: m["services"]["idp"]["networks"]
        .update(edge={"ipv4_address": str(caddy_ip)})),
    ("caddy outside the subnet", lambda m: m["services"]["caddy"]["networks"]["edge"]
        .update(ipv4_address="172.30.85.2")),
):
    broken = copy.deepcopy(merged)
    mutate(broken)
    assert edge_problem(broken) is not None, f"compose check missed: {label}"
    checks += 1
# A static, non-caddy address for another service is allowed.
ok = copy.deepcopy(merged)
ok["services"]["demo-app"]["networks"]["edge"] = {"ipv4_address": "172.30.84.3"}
assert edge_problem(ok) is None
checks += 1

assert "edge" in (services["idp"].get("networks") or {}), "the IdP must be reachable from caddy"
tls_idp_env = services["idp"]["environment"]
assert tls_idp_env["KEYSTONE_TRUST_PROXY"] == "1"
allow = tls_idp_env.get("KEYSTONE_TRUSTED_PROXIES", "")
entries = [e for e in allow.replace(",", " ").split() if e]
assert entries == [str(caddy_ip)], f"TLS must allowlist only caddy ({caddy_ip}), got {allow!r}"
checks += 1

result = config()
assert result.returncode == 0, result.stderr
plain_idp_env = json.loads(result.stdout)["services"]["idp"]["environment"]
for name in ("KEYSTONE_TRUST_PROXY", "KEYSTONE_TRUSTED_PROXIES"):
    assert name not in plain_idp_env, f"plain HTTP has no proxy and must not set {name}"
checks += 1


def boot(env_overrides, drop=()):
    """Run IDP_BIN with the merged TLS idp environment; return (status, output)."""
    env = {k: v for k, v in os.environ.items() if not k.startswith(("KEYSTONE_", "DEMO_"))}
    env.update({k: str(v) for k, v in tls_idp_env.items() if k not in drop})
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    with tempfile.TemporaryDirectory() as data:
        # Scratch data, a spare port, and no demo password (first-run setup),
        # whatever the caller's shell exports for other checks.
        env.update(DATA_DIR=data, USERS_FILE=f"{data}/users.json", PORT=str(port),
                   KEYSTONE_DEMO_PASSWORD="", **env_overrides)
        proc = subprocess.Popen([os.environ["IDP_BIN"]], env=env, text=True,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        try:
            for _ in range(50):
                if proc.poll() is not None:
                    break
                try:
                    with urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz", timeout=1) as r:
                        if r.status == 200:
                            proc.terminate()
                            proc.wait(timeout=10)
                            return "listening", ""
                except OSError:
                    time.sleep(0.2)
            else:
                proc.kill()
            out, _ = proc.communicate(timeout=10)
            return proc.returncode, out
        finally:
            if proc.poll() is None:
                proc.kill()


if os.environ.get("IDP_BIN"):
    # The compose TLS environment boots; without its allowlist it must not.
    status, out = boot({})
    # Boot refusals name the setting, never its value.
    reason = [line for line in out.splitlines() if "boot refused" in line]
    assert status == "listening", f"TLS idp environment did not boot: {status} {reason}"
    checks += 1
    for overrides, drop in (({}, ("KEYSTONE_TRUSTED_PROXIES",)),
                            ({"KEYSTONE_TRUSTED_PROXIES": ""}, ())):
        status, out = boot(overrides, drop)
        assert status not in (0, "listening"), "TLS env without an allowlist must refuse to boot"
        assert "boot refused" in out and "KEYSTONE_TRUSTED_PROXIES" in out, "unclear refusal"
        checks += 1
else:
    print("note: set IDP_BIN to also boot the TLS idp environment with and without its allowlist")

result = config(secret=None, env_file=str(ROOT / ".env.example"))
assert result.returncode == 0, result.stderr
services = json.loads(result.stdout)["services"]
for name, field in (("idp", "DEMO_CLIENT_SECRET"), ("demo-app", "CLIENT_SECRET")):
    assert services[name]["environment"]["KEYSTONE_DEV"] == "1"
    assert services[name]["environment"][field] == "local-demo-secret"
checks += 1
print(f"{checks} Compose production/dev/TLS checks passed (no containers started)")

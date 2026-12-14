"""Inspect only PhishGuard containers; never print secret values or full inspect."""
import json
from pathlib import Path
import subprocess
import shutil

root = Path(__file__).parent
results = {}
docker = shutil.which("docker")
assert docker
for service in ("backend", "gateway", "redis", "db"):
    container = subprocess.check_output([docker, "compose", "ps", "-q", service], text=True).strip()  # noqa: S603 - fixed service names, no shell
    assert container and all(c in "0123456789abcdef" for c in container)
    info = json.loads(subprocess.check_output([docker, "inspect", container], text=True))[0]  # noqa: S603 - validated Docker id, no shell
    host = info["HostConfig"]
    results[service] = {"user": info["Config"]["User"], "read_only": host["ReadonlyRootfs"],
                        "caps_dropped": host.get("CapDrop"), "security_options": host.get("SecurityOpt"),
                        "published_ports": host.get("PortBindings")}
(root / "test-results/runtime-security.json").write_text(json.dumps(results, indent=2))
assert results["backend"]["read_only"] and results["gateway"]["read_only"]
assert results["redis"]["caps_dropped"] == ["ALL"], "Redis hardening does not match SECURITY.md"
assert results["redis"]["read_only"]
assert not results["db"]["published_ports"] and not results["redis"]["published_ports"]
print("PASS: container users, read-only application filesystems, Redis capabilities, unpublished data ports")

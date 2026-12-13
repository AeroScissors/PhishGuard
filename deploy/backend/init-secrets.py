#!/usr/bin/env python3
"""Create the deployment's secrets once, on first start, inside a Docker volume.

Nothing is hardcoded and nothing is written to the repository. Existing files are
never replaced, so restarts keep the same secrets. Runs as root in the one-shot
`secrets` service so it can set ownership:

  db_password     owner 999 (postgres/redis), group 999, mode 0440
  redis_password  owner 999, group 999, mode 0440
  secret_key      owner 10001 (backend), group 999, mode 0400
"""
import os
import secrets
import sys
from pathlib import Path

root = Path(sys.argv[1] if len(sys.argv) > 1 else "/secrets")
root.mkdir(parents=True, exist_ok=True)
os.chown(root, 0, 999)
os.chmod(root, 0o750)

spec = {
    "db_password": (999, 999, 0o440, 32),
    "redis_password": (999, 999, 0o440, 32),
    "secret_key": (10001, 999, 0o400, 48),
}
for name, (uid, gid, mode, nbytes) in spec.items():
    path = root / name
    if path.exists() and path.stat().st_size > 0:
        state = "kept"
    else:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write(secrets.token_urlsafe(nbytes))
        state = "created"
    os.chown(path, uid, gid)
    os.chmod(path, mode)
    print(f"{name}: {state}")


# --- TLS certificate for the gateway -------------------------------------------
# Only when the tls directory is given and holds no certificate yet. A
# certificate you supplied yourself is never touched.
def make_self_signed(tls_dir: Path, hostname: str) -> str:
    import datetime
    import ipaddress

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    crt, key = tls_dir / "tls.crt", tls_dir / "tls.key"
    if crt.exists() and key.exists() and crt.stat().st_size > 0:
        return "kept"
    pk = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hostname)])
    sans = {hostname, "localhost"}
    alt = [x509.DNSName(h) for h in sorted(sans)] + [x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name)
        .public_key(pk.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=825))
        .add_extension(x509.SubjectAlternativeName(alt), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .sign(pk, hashes.SHA256())
    )
    fd = os.open(key, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(pk.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    crt.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    # nginx-unprivileged runs as uid 101.
    os.chown(key, 101, 101)
    os.chmod(key, 0o400)
    os.chown(crt, 101, 101)
    os.chmod(crt, 0o444)
    return f"created self-signed certificate for {hostname}"


if len(sys.argv) > 2:
    tls_dir = Path(sys.argv[2])
    tls_dir.mkdir(parents=True, exist_ok=True)
    host = os.environ.get("PHISHGUARD_HOSTNAME", "").strip() or "localhost"
    print("tls:", make_self_signed(tls_dir, host))

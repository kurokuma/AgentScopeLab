import argparse
import getpass
import ipaddress
import json
import os
import re
import secrets
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from backend.passwords import USERNAME_PATTERN, password_verifier


def write_new(path: Path, content: bytes, mode: int = 0o600):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    with os.fdopen(fd, "wb") as file:
        file.write(content)


def make_account(role: str, password: str) -> dict:
    salt = secrets.token_bytes(16)
    return {"role": role, "salt": salt.hex(), "verifier": password_verifier(password, salt).hex()}


def san_name(value: str):
    try:
        return x509.IPAddress(ipaddress.IPv4Address(value))
    except ipaddress.AddressValueError:
        if not re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?", value) or ".." in value:
            raise ValueError("Host must be an IPv4 address or a lowercase DNS name") from None
        return x509.DNSName(value)


def issue_certificate(directory: Path, hosts: list[str]):
    names = [san_name(host) for host in hosts]
    directory.mkdir(mode=0o700, parents=True, exist_ok=False)
    now = datetime.now(UTC)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    server_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "AgentScope Lab local CA")])
    server_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "AgentScope Lab")])
    ca_cert = (
        x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name).public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=397))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, None, None), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    server_cert = (
        x509.CertificateBuilder().subject_name(server_name).issuer_name(ca_name).public_key(server_key.public_key())
        .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.SubjectAlternativeName(names), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(server_key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    write_new(directory / "server.key", server_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption(),
    ))
    write_new(directory / "server.crt", server_cert.public_bytes(serialization.Encoding.PEM))
    write_new(directory.parent / "ca.crt", ca_cert.public_bytes(serialization.Encoding.PEM), 0o644)


def nft_rules(interface, target, admin):
    return f'''table inet agentscope_lab {{
  chain ingress {{
    type filter hook prerouting priority -150; policy accept;
    fib daddr type local tcp dport {{ 8080, 8443 }} iifname "{interface}" ip saddr {target} counter accept
    fib daddr type local tcp dport 3000 iifname "{interface}" ip saddr {admin} counter accept
    fib daddr type local tcp dport {{ 3000, 8080, 8443 }} counter drop
  }}
}}
'''


def prompt_password(username):
    password = getpass.getpass(f"{username} password (12–256 characters): ")
    if not 12 <= len(password) <= 256 or password != getpass.getpass("Confirm password: "):
        raise ValueError(f"Password confirmation failed for {username}")
    return password


def publish(host: str, target_source=None, admin_source=None):
    """Listen on every address of this computer and accept the console under one more name.

    The console stays usable under its earlier addresses. The replaced certificate is kept in .local/previous-<time>.
    """
    san_name(host)
    env, local = Path(".env"), Path(".local")
    if not env.is_file() or not (local / "tls").is_dir():
        raise ValueError("Run the first setup before --publish")
    lines = env.read_text(encoding="utf-8").splitlines()
    values = dict(line.split("=", 1) for line in lines if "=" in line)
    origins = [origin.strip() for origin in values["LAB_ORIGIN"].split(",")]
    if f"https://{host}:3000" not in origins:
        origins.append(f"https://{host}:3000")
    changes = {"LAB_ORIGIN": ",".join(origins), "TARGET_BIND": "0.0.0.0", "ADMIN_BIND": "0.0.0.0"}
    if target_source:
        changes["TARGET_ALLOW"] = str(target_source)
    if admin_source:
        changes["ADMIN_ALLOW"] = str(admin_source)
    previous = local / f"previous-{datetime.now(UTC):%Y%m%dT%H%M%S%f}"
    previous.mkdir(mode=0o700)
    (local / "tls").rename(previous / "tls")
    if (local / "ca.crt").exists():
        (local / "ca.crt").rename(previous / "ca.crt")
    write_new(previous / "env", env.read_bytes())
    issue_certificate(local / "tls", [urlsplit(origin).hostname for origin in origins])
    kept = [line for line in lines if line.split("=", 1)[0] not in changes]
    write_new(Path(".env.new"), "".join(f"{line}\n" for line in [*kept, *(f"{k}={v}" for k, v in changes.items())]).encode())
    Path(".env.new").replace(env)
    return previous


def main():
    parser = argparse.ArgumentParser(description="Create first-run AgentScope Lab configuration")
    parser.add_argument("--local-only", action="store_true", help="Publish ports only on the host loopback address")
    parser.add_argument("--publish", metavar="HOST",
                        help="Change an existing setup to listen on 0.0.0.0 and to serve the console at this LAN address")
    parser.add_argument("--host", help="Desktop-visible lab IPv4 address or DNS name")
    parser.add_argument("--target-source", type=ipaddress.IPv4Network)
    parser.add_argument("--admin-source", type=ipaddress.IPv4Network)
    parser.add_argument("--lan-interface", help="Linux ingress interface name used in nftables rules")
    parser.add_argument("--admin-user", default="admin")
    parser.add_argument("--viewer-user", default="viewer")
    args = parser.parse_args()
    try:
        if args.publish:
            if args.local_only or args.host or args.lan_interface:
                raise ValueError("--publish takes only --target-source and --admin-source")
            previous = publish(args.publish, args.target_source, args.admin_source)
            print(f"Updated .env and issued a new .local/ca.crt. Earlier files: {previous.as_posix()}")
            print("Apply with: docker compose up -d --build --wait")
            return
        if args.local_only:
            if args.host not in (None, "127.0.0.1") or args.lan_interface:
                raise ValueError("Loopback setup uses 127.0.0.1 and takes no --lan-interface")
            args.host = "127.0.0.1"
            args.target_source = args.target_source or ipaddress.IPv4Network("127.0.0.1/32")
            args.admin_source = args.admin_source or ipaddress.IPv4Network("127.0.0.1/32")
        else:
            if not (args.host and args.target_source and args.admin_source and args.lan_interface):
                raise ValueError("LAN setup needs --host, --target-source, --admin-source and --lan-interface")
            if not re.fullmatch(r"[a-zA-Z0-9_.-]{1,15}", args.lan_interface):
                raise ValueError("Invalid Linux interface name")
            if args.target_source.overlaps(args.admin_source):
                raise ValueError("Target and administrator source ranges must be separate")
        san_name(args.host)
        usernames = (args.admin_user, args.viewer_user)
        if usernames[0] == usernames[1] or not all(USERNAME_PATTERN.fullmatch(name) for name in usernames):
            raise ValueError("Administrator and viewer need valid, distinct usernames")
        if Path(".env").exists() or Path(".local").exists():
            raise ValueError("Existing .env or .local found")
        admin_password = prompt_password(args.admin_user)
        viewer_password = prompt_password(args.viewer_user)
        if admin_password == viewer_password:
            raise ValueError("Administrator and viewer need distinct passwords")
        local = Path(".local")
        issue_certificate(local / "tls", [args.host])
        accounts = {
            args.admin_user: make_account("admin", admin_password),
            args.viewer_user: make_account("viewer", viewer_password),
        }
        write_new(local / "accounts.json", json.dumps(accounts).encode())
        if not args.local_only:
            write_new(local / "lab.nft", nft_rules(args.lan_interface, args.target_source, args.admin_source).encode())
        bindings = "TARGET_BIND=127.0.0.1\nADMIN_BIND=127.0.0.1\n" if args.local_only else ""
        write_new(Path(".env"), (
            f"LAB_ORIGIN=https://{args.host}:3000\n"
            f"TARGET_ALLOW={args.target_source}\nADMIN_ALLOW={args.admin_source}\n"
            f"POSTGRES_PASSWORD={secrets.token_hex(32)}\nPOSTGRES_ADMIN_PASSWORD={secrets.token_hex(32)}\n"
            f"POSTGRES_INGRESS_PASSWORD={secrets.token_hex(32)}\n{bindings}"
        ).encode())
    except ValueError as error:
        parser.error(str(error))
    print("Created .env and .local/ca.crt" + ("" if args.local_only else " and .local/lab.nft"))


if __name__ == "__main__":
    main()

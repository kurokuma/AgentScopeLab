import hashlib
import re

USERNAME_PATTERN = re.compile(r"[a-z][a-z0-9_.-]{0,47}\Z")


def password_verifier(password: str, salt: bytes) -> bytes:
    return hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**15, r=8, p=3, maxmem=64 * 1024**2)

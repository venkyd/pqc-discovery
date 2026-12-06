"""Cache keys. MD5 here names entries; it protects nothing."""
import hashlib


def cache_key(name: str) -> str:
    return hashlib.md5(name.encode()).hexdigest()

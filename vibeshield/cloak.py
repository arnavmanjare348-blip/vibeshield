"""Secret cloaking: move real secrets to OS Keychain/encrypted vault, rewrite .env with shadow tokens."""

import os
import re
import json
import base64
import hashlib
import secrets
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

try:
    import keyring
    KEYRING_AVAILABLE = True
except ImportError:
    KEYRING_AVAILABLE = False

VAULT_DIR = Path.home() / ".vibeshield"
VAULT_FILE = VAULT_DIR / "vault.enc"
VAULT_META = VAULT_DIR / "vault.meta.json"
SERVICE_NAME = "vibeshield"
SHADOW_PREFIX = "vs_cloak_"

_env_cache: Dict[str, str] = {}


def _ensure_vault_dir() -> None:
    VAULT_DIR.mkdir(mode=0o700, exist_ok=True)
    # Ensure directory permissions are correct (fix if umask changed them)
    VAULT_DIR.chmod(0o700)


def _derive_key(password: bytes, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=100_000,
    )
    return base64.urlsafe_b64encode(kdf.derive(password))


def _get_master_password() -> bytes:
    pwd = os.environ.get("VIBESHIELD_MASTER_PASSWORD")
    if pwd:
        return pwd.encode()
    if KEYRING_AVAILABLE:
        pwd = keyring.get_password(SERVICE_NAME, "master")
        if pwd:
            return pwd.encode()
        # Auto-generate and store a secure master password
        pwd = secrets.token_urlsafe(32)
        keyring.set_password(SERVICE_NAME, "master", pwd)
        return pwd.encode()
    raise RuntimeError(
        "No master password. Set VIBESHIELD_MASTER_PASSWORD env var or run in an environment with keyring support."
    )


def _load_vault() -> Dict[str, str]:
    if not VAULT_FILE.exists():
        return {}
    try:
        # Ensure file permissions are restrictive
        VAULT_FILE.chmod(0o600)
        salt = VAULT_FILE.read_bytes()[:16]
        data = VAULT_FILE.read_bytes()[16:]
        key = _derive_key(_get_master_password(), salt)
        f = Fernet(key)
        decrypted = f.decrypt(data)
        return json.loads(decrypted.decode())
    except Exception:
        return {}


def _save_vault(vault: Dict[str, str]) -> None:
    _ensure_vault_dir()
    salt = os.urandom(16)
    key = _derive_key(_get_master_password(), salt)
    f = Fernet(key)
    encrypted = f.encrypt(json.dumps(vault).encode())
    VAULT_FILE.write_bytes(salt + encrypted)
    VAULT_FILE.chmod(0o600)


def _store_in_keyring(key: str, value: str) -> bool:
    if not KEYRING_AVAILABLE:
        return False
    try:
        keyring.set_password(SERVICE_NAME, key, value)
        return True
    except Exception:
        return False


def _retrieve_from_keyring(key: str) -> Optional[str]:
    if not KEYRING_AVAILABLE:
        return None
    try:
        return keyring.get_password(SERVICE_NAME, key)
    except Exception:
        return None


def _delete_from_keyring(key: str) -> bool:
    if not KEYRING_AVAILABLE:
        return False
    try:
        keyring.delete_password(SERVICE_NAME, key)
        return True
    except Exception:
        return False


def _hash_token(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()[:16]


def _generate_shadow_token(original_value: str) -> str:
    return f"{SHADOW_PREFIX}{_hash_token(original_value)}"


def _parse_env_file(env_path: Path) -> Dict[str, str]:
    result = {}
    content = env_path.read_text(encoding="utf-8")
    for line in content.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" in line:
            k, v = line.split("=", 1)
            result[k.strip()] = v.strip().strip('"').strip("'")
    return result


def _write_env_file(env_path: Path, env_vars: Dict[str, str]) -> None:
    """Write .env file preserving comments and blank lines."""
    original_lines = []
    if env_path.exists():
        original_lines = env_path.read_text(encoding="utf-8").splitlines()

    # Track which keys we've written
    written = set()
    output_lines = []

    for line in original_lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            # Preserve comments and blank lines
            output_lines.append(line)
        elif "=" in line:
            k = line.split("=", 1)[0].strip()
            if k in env_vars:
                output_lines.append(f'{k}="{env_vars[k]}"')
                written.add(k)
            else:
                output_lines.append(line)
        else:
            output_lines.append(line)

    # Append any new keys not in original file
    for k, v in env_vars.items():
        if k not in written:
            output_lines.append(f'{k}="{v}"')

    env_path.write_text("\n".join(output_lines) + "\n", encoding="utf-8")


def cloak_env(env_path: str = ".env") -> Dict[str, str]:
    """Move real secrets to keyring/vault, rewrite .env with shadow tokens."""
    env_file = Path(env_path).resolve()
    if not env_file.exists():
        raise FileNotFoundError(f".env not found: {env_file}")

    original = _parse_env_file(env_file)
    vault = _load_vault()
    meta = {}
    if VAULT_META.exists():
        meta = json.loads(VAULT_META.read_text())

    cloaked = {}
    changed = False

    for key, value in original.items():
        if value.startswith(SHADOW_PREFIX):
            cloaked[key] = value
            continue

        shadow = _generate_shadow_token(value)
        stored_in_keyring = False

        if KEYRING_AVAILABLE:
            stored_in_keyring = _store_in_keyring(key, value)

        # Always save to vault as backup/primary
        vault[key] = value
        _save_vault(vault)

        meta[key] = {"shadow": shadow, "in_keyring": stored_in_keyring and KEYRING_AVAILABLE}
        cloaked[key] = shadow
        changed = True

    if changed:
        _write_env_file(env_file, cloaked)
        _ensure_vault_dir()
        VAULT_META.write_text(json.dumps(meta, indent=2))
        VAULT_META.chmod(0o600)

    return cloaked


def uncloak_env(env_path: str = ".env") -> Dict[str, str]:
    """Restore real values from vault/keyring back to .env."""
    env_file = Path(env_path).resolve()
    if not env_file.exists():
        raise FileNotFoundError(f".env not found: {env_file}")

    current = _parse_env_file(env_file)
    vault = _load_vault()
    meta = {}
    if VAULT_META.exists():
        meta = json.loads(VAULT_META.read_text())

    restored = {}
    changed = False

    for key, value in current.items():
        if not value.startswith(SHADOW_PREFIX):
            restored[key] = value
            continue

        real_value = None
        if meta.get(key, {}).get("in_keyring"):
            real_value = _retrieve_from_keyring(key)
        if real_value is None and key in vault:
            real_value = vault[key]

        if real_value is not None:
            restored[key] = real_value
            changed = True
        else:
            restored[key] = value

    if changed:
        _write_env_file(env_file, restored)

    return restored


def _redact_secrets(text: str, secrets: Dict[str, str]) -> str:
    result = text
    for real_value in secrets.values():
        if real_value and real_value in result:
            result = result.replace(real_value, f"{SHADOW_PREFIX}REDACTED")
    return result


def run_with_secrets(cmd: List[str], env_path: str = ".env") -> subprocess.CompletedProcess:
    """Spawn subprocess with real secrets injected, streaming output with redaction."""
    env_file = Path(env_path).resolve()
    if not env_file.exists():
        raise FileNotFoundError(f".env not found: {env_file}")

    current = _parse_env_file(env_file)
    vault = _load_vault()
    meta = {}
    if VAULT_META.exists():
        meta = json.loads(VAULT_META.read_text())

    real_env = os.environ.copy()
    secrets_map = {}

    for key, value in current.items():
        if not value.startswith(SHADOW_PREFIX):
            real_env[key] = value
            secrets_map[key] = value
            continue

        real_value = None
        if meta.get(key, {}).get("in_keyring"):
            real_value = _retrieve_from_keyring(key)
        if real_value is None and key in vault:
            real_value = vault[key]

        if real_value is not None:
            real_env[key] = real_value
            secrets_map[key] = real_value
        else:
            real_env[key] = value

    # Resolve command via shutil.which for Windows .cmd/.exe shims (npm, npx, etc.)
    resolved_cmd = [shutil.which(cmd[0]) or cmd[0]] + cmd[1:]

    proc = subprocess.Popen(
        resolved_cmd,
        env=real_env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        bufsize=1,
        shell=False,
    )

    stdout_lines = []
    stderr_lines = []

    def stream_and_redact(pipe, collector, label):
        for line in iter(pipe.readline, ""):
            if not line:
                break
            redacted = _redact_secrets(line, secrets_map)
            collector.append(redacted)
            print(f"[{label}] {redacted}", end="", flush=True)

    import threading
    t_out = threading.Thread(target=stream_and_redact, args=(proc.stdout, stdout_lines, "OUT"))
    t_err = threading.Thread(target=stream_and_redact, args=(proc.stderr, stderr_lines, "ERR"))
    t_out.start()
    t_err.start()
    t_out.join()
    t_err.join()

    proc.wait()
    return subprocess.CompletedProcess(
        args=cmd,
        returncode=proc.returncode,
        stdout="".join(stdout_lines),
        stderr="".join(stderr_lines),
    )


def list_cloaked(env_path: str = ".env") -> Dict[str, str]:
    """List all cloaked keys and their shadow tokens."""
    env_file = Path(env_path).resolve()
    current = _parse_env_file(env_file)
    return {k: v for k, v in current.items() if v.startswith(SHADOW_PREFIX)}


GITIGNORE_ENTRIES = [
    ".env",
    ".env.*",
    "!.env.example",
    ".vibeshield/",
    "*.enc",
]

CURSORIGNORE_ENTRIES = [
    ".env",
    ".env.*",
    "!.env.example",
    ".vibeshield/",
    "*.enc",
]

OPENCODEIGNORE_ENTRIES = [
    ".env",
    ".env.*",
    "!.env.example",
    ".vibeshield/",
    "*.enc",
]


def _ensure_ignore_file(path: Path, entries: List[str], name: str) -> bool:
    """Ensure ignore file exists with required entries. Returns True if modified."""
    existing_lines = set()
    if path.exists():
        existing_lines = set(path.read_text(encoding="utf-8").splitlines())
    
    modified = False
    for entry in entries:
        if entry not in existing_lines:
            existing_lines.add(entry)
            modified = True
    
    if modified:
        # Preserve existing content, append new entries
        new_content = "\n".join(sorted(existing_lines)) + "\n"
        path.write_text(new_content, encoding="utf-8")
    
    return modified


def init_project(project_root: str = ".", run_cloak: bool = False) -> Dict[str, any]:
    """
    Initialize vibeshield in a project:
    - Creates/updates .gitignore, .cursorignore, .opencodeignore
    - Optionally runs cloak if .env exists
    """
    root = Path(project_root).resolve()
    result = {
        "gitignore_modified": False,
        "cursorignore_modified": False,
        "opencodeignore_modified": False,
        "cloak_result": None,
    }
    
    # .gitignore
    gitignore_path = root / ".gitignore"
    result["gitignore_modified"] = _ensure_ignore_file(gitignore_path, GITIGNORE_ENTRIES, ".gitignore")
    
    # .cursorignore
    cursorignore_path = root / ".cursorignore"
    result["cursorignore_modified"] = _ensure_ignore_file(cursorignore_path, CURSORIGNORE_ENTRIES, ".cursorignore")
    
    # .opencodeignore
    opencodeignore_path = root / ".opencodeignore"
    result["opencodeignore_modified"] = _ensure_ignore_file(opencodeignore_path, OPENCODEIGNORE_ENTRIES, ".opencodeignore")
    
    # Optionally run cloak
    env_path = root / ".env"
    if run_cloak and env_path.exists():
        result["cloak_result"] = cloak_env(str(env_path))
    
    return result
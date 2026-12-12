"""Tests for vibeshield.cloak module."""

import os
import tempfile
import shutil
from pathlib import Path
import pytest
from unittest.mock import patch, MagicMock

from vibeshield.cloak import (
    cloak_env,
    uncloak_env,
    run_with_secrets,
    list_cloaked,
    init_project,
    _generate_shadow_token,
    _hash_token,
    _parse_env_file,
    _write_env_file,
    VAULT_DIR,
    VAULT_FILE,
    VAULT_META,
    SHADOW_PREFIX,
)


@pytest.fixture(autouse=True)
def master_password():
    """Set master password for tests."""
    os.environ["VIBESHIELD_MASTER_PASSWORD"] = "test-master-password"
    yield
    if "VIBESHIELD_MASTER_PASSWORD" in os.environ:
        del os.environ["VIBESHIELD_MASTER_PASSWORD"]


@pytest.fixture
def temp_env():
    """Create a temporary .env file for testing."""
    with tempfile.TemporaryDirectory() as tmpdir:
        env_path = Path(tmpdir) / ".env"
        yield env_path


@pytest.fixture(autouse=True)
def cleanup_vault():
    """Clean up vault before and after each test."""
    if VAULT_DIR.exists():
        shutil.rmtree(VAULT_DIR)
    yield
    if VAULT_DIR.exists():
        shutil.rmtree(VAULT_DIR)


def test_hash_token_deterministic():
    """Same value produces same hash."""
    val = "test-secret-123"
    h1 = _hash_token(val)
    h2 = _hash_token(val)
    assert h1 == h2
    assert len(h1) == 16


def test_shadow_token_format():
    """Shadow token has correct prefix and length."""
    val = "my-secret"
    token = _generate_shadow_token(val)
    assert token.startswith(SHADOW_PREFIX)
    assert len(token) == len(SHADOW_PREFIX) + 16


def test_parse_env_file(temp_env):
    """Parse .env with various formats."""
    content = '''
# Comment
KEY1=value1
KEY2="quoted value"
KEY3='single quoted'
KEY4=value with spaces
EMPTY=
'''
    temp_env.write_text(content)
    parsed = _parse_env_file(temp_env)
    assert parsed["KEY1"] == "value1"
    assert parsed["KEY2"] == "quoted value"
    assert parsed["KEY3"] == "single quoted"
    assert parsed["KEY4"] == "value with spaces"
    assert parsed["EMPTY"] == ""


def test_write_env_file(temp_env):
    """Write .env preserves values."""
    env_vars = {"KEY1": "value1", "KEY2": "value with spaces", "KEY3": "special!@#$%"}
    _write_env_file(temp_env, env_vars)
    content = temp_env.read_text()
    for k, v in env_vars.items():
        assert f'{k}="{v}"' in content


def test_cloak_env_basic(temp_env):
    """Basic cloaking moves values to vault and writes shadows."""
    temp_env.write_text('API_KEY="sk_live_abc123"\nDATABASE_URL="postgres://user:pass@localhost/db"\n')
    cloaked = cloak_env(str(temp_env))

    assert len(cloaked) == 2
    assert "API_KEY" in cloaked
    assert "DATABASE_URL" in cloaked
    assert cloaked["API_KEY"].startswith(SHADOW_PREFIX)
    assert cloaked["DATABASE_URL"].startswith(SHADOW_PREFIX)

    # Check .env rewritten
    content = temp_env.read_text()
    assert "sk_live_abc123" not in content
    assert "postgres://user:pass@localhost/db" not in content
    assert cloaked["API_KEY"] in content
    assert cloaked["DATABASE_URL"] in content

    # Check vault exists
    assert VAULT_FILE.exists()
    assert VAULT_META.exists()


def test_cloak_env_idempotent(temp_env):
    """Running cloak twice doesn't double-cloak."""
    temp_env.write_text('SECRET="my-secret"\n')
    cloak_env(str(temp_env))
    first_shadow = list_cloaked(str(temp_env))["SECRET"]

    cloak_env(str(temp_env))
    second_shadow = list_cloaked(str(temp_env))["SECRET"]

    assert first_shadow == second_shadow


def test_uncloak_env_restores(temp_env):
    """Uncloak restores original values."""
    temp_env.write_text('API_KEY="sk_test_123"\n')
    cloak_env(str(temp_env))
    uncloak_env(str(temp_env))

    content = temp_env.read_text()
    assert "sk_test_123" in content
    assert SHADOW_PREFIX not in content


def test_uncloak_idempotent(temp_env):
    """Uncloak on already-uncloaked file is safe."""
    temp_env.write_text('KEY="value"\n')
    uncloak_env(str(temp_env))  # Should not error
    content = temp_env.read_text()
    assert 'KEY="value"' in content


def test_list_cloaked(temp_env):
    """List shows only shadowed keys."""
    temp_env.write_text('REAL="value"\nSHADOWED="vs_cloak_abc123"\n')
    cloak_env(str(temp_env))
    listed = list_cloaked(str(temp_env))
    assert "SHADOWED" in listed
    assert listed["SHADOWED"] == "vs_cloak_abc123"


def test_run_with_secrets_injects_env(temp_env):
    """run_with_secrets injects real values into subprocess env."""
    temp_env.write_text('MY_SECRET="injected-value"\n')
    cloak_env(str(temp_env))

    # Use python -c to write to a temp file instead of stdout to avoid redaction
    import tempfile
    with tempfile.NamedTemporaryFile(mode='w', delete=False, suffix='.txt') as tf:
        temp_file = tf.name
    try:
        result = run_with_secrets(["python", "-c", f"import os; open('{temp_file}', 'w').write(os.environ.get('MY_SECRET', 'NOT_SET'))"], str(temp_env))
        assert result.returncode == 0
        with open(temp_file) as f:
            content = f.read()
        assert "injected-value" in content
    finally:
        os.unlink(temp_file)


def test_run_with_secrets_redacts_output(temp_env):
    """run_with_secrets redacts real secrets from stdout/stderr."""
    temp_env.write_text('SECRET="super-secret-token"\n')
    cloak_env(str(temp_env))

    # Print the secret to stdout
    result = run_with_secrets(["python", "-c", "import os; print(os.environ['SECRET'])"], str(temp_env))
    assert result.returncode == 0
    # Output should be redacted
    assert "super-secret-token" not in result.stdout
    assert "vs_cloak_REDACTED" in result.stdout or "REDACTED" in result.stdout


def test_cloak_env_missing_file(temp_env):
    """Cloak fails gracefully on missing .env."""
    missing = temp_env.parent / "missing.env"
    with pytest.raises(FileNotFoundError):
        cloak_env(str(missing))


def test_shadow_token_deterministic_across_runs(temp_env):
    """Same secret produces same shadow token across runs."""
    temp_env.write_text('KEY="same-secret"\n')
    cloak_env(str(temp_env))
    first = list_cloaked(str(temp_env))["KEY"]

    # Simulate new process by clearing cache and re-cloaking
    import vibeshield.cloak as cloak_mod
    cloak_mod._env_cache.clear()

    # Re-cloak (simulating fresh run)
    uncloak_env(str(temp_env))
    cloak_env(str(temp_env))
    second = list_cloaked(str(temp_env))["KEY"]

    assert first == second


def test_cloak_preserves_comments(temp_env):
    """Cloak preserves comments in .env."""
    temp_env.write_text('# This is a comment\nAPI_KEY="secret"\n# Another comment\n')
    cloak_env(str(temp_env))
    content = temp_env.read_text()
    assert "# This is a comment" in content
    assert "# Another comment" in content


def test_cloak_handles_special_chars(temp_env):
    """Cloak handles special characters in secrets."""
    temp_env.write_text('SECRET="special!@#$%^&*()_+-=[]{}|;:,.<>?"\n')
    cloaked = cloak_env(str(temp_env))
    assert len(cloaked) == 1
    uncloak_env(str(temp_env))
    content = temp_env.read_text()
    assert "special!@#$%^&*()_+-=[]{}|;:,.<>?" in content


def test_init_project_creates_ignore_files():
    """init_project creates .gitignore, .cursorignore, .opencodeignore with correct entries."""
    with tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        result = init_project(str(root), run_cloak=False)
        
        assert result["gitignore_modified"] is True
        assert result["cursorignore_modified"] is True
        assert result["opencodeignore_modified"] is True
        
        gitignore = root / ".gitignore"
        cursorignore = root / ".cursorignore"
        opencodeignore = root / ".opencodeignore"
        
        assert gitignore.exists()
        assert cursorignore.exists()
        assert opencodeignore.exists()
        
        # Check entries
        for path in [gitignore, cursorignore, opencodeignore]:
            content = path.read_text()
            for entry in [".env", ".env.*", "!.env.example", ".vibeshield/", "*.enc"]:
                assert entry in content


def test_init_project_idempotent():
    """Running init_project twice doesn't double-add entries."""
    with tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        
        result1 = init_project(str(root), run_cloak=False)
        result2 = init_project(str(root), run_cloak=False)
        
        assert result1["gitignore_modified"] is True
        assert result2["gitignore_modified"] is False
        assert result2["cursorignore_modified"] is False
        assert result2["opencodeignore_modified"] is False
        
        # Count lines - should not duplicate
        gitignore = root / ".gitignore"
        lines = set(gitignore.read_text().splitlines())
        for entry in [".env", ".env.*", "!.env.example", ".vibeshield/", "*.enc"]:
            assert entry in lines


def test_init_project_with_cloak(temp_env):
    """init_project with run_cloak=True cloaks existing .env."""
    with tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        env_path = root / ".env"
        env_path.write_text('API_KEY="sk_test_12345678901234567890"\n')
        
        result = init_project(str(root), run_cloak=True)
        
        assert result["cloak_result"] is not None
        assert len(result["cloak_result"]) == 1
        assert "API_KEY" in result["cloak_result"]
        
        # Check .env was rewritten
        content = env_path.read_text()
        assert "sk_test_12345678901234567890" not in content
        assert "vs_cloak_" in content


def test_init_project_preserves_existing_ignore_files():
    """init_project preserves existing entries in ignore files."""
    with tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        gitignore = root / ".gitignore"
        gitignore.write_text("# Custom\nnode_modules/\ncustom.txt\n")
        
        result = init_project(str(root), run_cloak=False)
        
        content = gitignore.read_text()
        assert "node_modules/" in content
        assert "custom.txt" in content
        # New entries added
        assert ".env" in content
        assert ".vibeshield/" in content


def test_auto_bootstrap_master_password(monkeypatch):
    """Test that _get_master_password auto-generates and stores a master password when keyring is empty."""
    from vibeshield.cloak import _get_master_password
    import keyring
    
    # Remove any existing master password from keyring
    try:
        keyring.delete_password("vibeshield", "master")
    except Exception:
        pass
    
    # Remove env var if set
    if "VIBESHIELD_MASTER_PASSWORD" in os.environ:
        monkeypatch.delenv("VIBESHIELD_MASTER_PASSWORD")
    
    # Should auto-generate and store
    pwd1 = _get_master_password()
    assert isinstance(pwd1, bytes)
    assert len(pwd1) > 20  # URL-safe base64 of 32 bytes
    
    # Should retrieve the same password from keyring
    pwd2 = _get_master_password()
    assert pwd1 == pwd2
    
    # Verify it's stored in keyring
    stored = keyring.get_password("vibeshield", "master")
    assert stored is not None
    assert stored == pwd1.decode()


def test_run_with_secrets_resolves_command_via_shutil_which(temp_env):
    """run_with_secrets resolves cmd[0] via shutil.which for Windows shims."""
    temp_env.write_text('SECRET="test-value"\n')
    cloak_env(str(temp_env))

    with patch("shutil.which", return_value="/usr/bin/python3") as mock_which:
        with patch("subprocess.Popen") as mock_popen:
            mock_proc = MagicMock()
            mock_proc.stdout = iter(["output\n", ""])
            mock_proc.stderr = iter([""])
            mock_proc.wait.return_value = None
            mock_proc.returncode = 0
            mock_popen.return_value = mock_proc

            run_with_secrets(["python", "-c", "print('hello')"], str(temp_env))

            # Verify shutil.which was called with the command
            mock_which.assert_called_once_with("python")
            # Verify Popen was called with resolved command and shell=False
            mock_popen.assert_called_once()
            args, kwargs = mock_popen.call_args
            assert args[0] == ["/usr/bin/python3", "-c", "print('hello')"]
            assert kwargs.get("shell") is False


def test_run_with_secrets_fallback_when_which_returns_none(temp_env):
    """run_with_secrets falls back to original command when shutil.which returns None."""
    temp_env.write_text('SECRET="test-value"\n')
    cloak_env(str(temp_env))

    with patch("shutil.which", return_value=None) as mock_which:
        with patch("subprocess.Popen") as mock_popen:
            mock_proc = MagicMock()
            mock_proc.stdout = iter(["output\n", ""])
            mock_proc.stderr = iter([""])
            mock_proc.wait.return_value = None
            mock_proc.returncode = 0
            mock_popen.return_value = mock_proc

            run_with_secrets(["customcmd", "arg1"], str(temp_env))

            mock_which.assert_called_once_with("customcmd")
            args, kwargs = mock_popen.call_args
            assert args[0] == ["customcmd", "arg1"]
            assert kwargs.get("shell") is False
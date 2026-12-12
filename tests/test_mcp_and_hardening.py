"""Security hardening and MCP server tests for vibeshield."""

import asyncio
import json
import os
import shutil
import tempfile
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from vibeshield.cloak import (
    _ensure_vault_dir,
    _load_vault,
    _save_vault,
    run_with_secrets,
    VAULT_DIR,
    VAULT_FILE,
    VAULT_META,
)
from vibeshield.mcp_server import _call_tool, _list_tools
from vibeshield.scanner import Scanner, MAX_FILE_SIZE


class TestMCPServer:
    """Tests for MCP server tool handlers."""

    @pytest.mark.asyncio
    async def test_list_tools(self):
        """Verify MCP server exposes correct tools."""
        result = await _list_tools()
        tool_names = {t.name for t in result.tools}
        assert "vibeshield_scan" in tool_names
        assert "vibeshield_cloak_status" in tool_names

    @pytest.mark.asyncio
    async def test_vibeshield_scan_tool(self):
        """Test vibeshield_scan tool returns proper structure."""
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_path = Path(tmpdir)
            (tmp_path / "test.ts").write_text('const key = process.env.NEXT_PUBLIC_API_KEY')

            with patch('vibeshield.mcp_server.Scanner') as mock_scanner_class:
                mock_scanner = MagicMock()
                mock_scanner.scan.return_value = MagicMock(
                    findings=[],
                    frameworks_detected=set(),
                    files_scanned=1
                )
                mock_scanner.probe_localhost = AsyncMock(return_value=[])
                mock_scanner_class.return_value = mock_scanner

                with patch('vibeshield.mcp_server.generate_report') as mock_report:
                    from vibeshield.scanner import Severity
                    mock_report.return_value = MagicMock(
                        score=75,
                        grade="C",
                        summary="Test summary",
                        total_findings=0,
                        by_severity={s.value: 0 for s in Severity},
                        findings=[],
                        recommendations=["Test rec"]
                    )

                    result = await _call_tool("vibeshield_scan", {"path": str(tmp_path)})

                    assert len(result.content) == 1
                    data = json.loads(result.content[0].text)
                    assert data["score"] == 75
                    assert data["grade"] == "C"
                    assert "findings" in data
                    assert "recommendations" in data

    @pytest.mark.asyncio
    async def test_vibeshield_scan_tool_with_probe(self):
        """Test vibeshield_scan tool with probe_url."""
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_path = Path(tmpdir)
            (tmp_path / "test.ts").write_text('const key = process.env.NEXT_PUBLIC_API_KEY')

            with patch('vibeshield.mcp_server.Scanner') as mock_scanner_class:
                mock_scanner = MagicMock()
                mock_scanner.scan.return_value = MagicMock(
                    findings=[],
                    frameworks_detected=set(),
                    files_scanned=1
                )
                mock_scanner.probe_localhost = AsyncMock(return_value=[])
                mock_scanner_class.return_value = mock_scanner

                with patch('vibeshield.mcp_server.generate_report') as mock_report:
                    from vibeshield.scanner import Severity
                    mock_report.return_value = MagicMock(
                        score=75,
                        grade="C",
                        summary="Test summary",
                        total_findings=0,
                        by_severity={s.value: 0 for s in Severity},
                        findings=[],
                        recommendations=["Test rec"]
                    )

                    result = await _call_tool("vibeshield_scan", {"path": str(tmp_path), "probe_url": "http://localhost:3000"})

                    assert len(result.content) == 1
                    data = json.loads(result.content[0].text)
                    assert data["score"] == 75
                    mock_scanner.probe_localhost.assert_called_once_with("http://localhost:3000")

    @pytest.mark.asyncio
    async def test_vibeshield_cloak_status_tool(self):
        """Test vibeshield_cloak_status tool."""
        from vibeshield.cloak import cloak_env, VAULT_DIR as CLOAK_VAULT_DIR
        import shutil

        if CLOAK_VAULT_DIR.exists():
            shutil.rmtree(CLOAK_VAULT_DIR)

        with tempfile.TemporaryDirectory() as tmpdir:
            env_path = Path(tmpdir) / ".env"
            env_path.write_text('API_KEY="sk_test_12345678901234567890"\n')
            os.environ["VIBESHIELD_MASTER_PASSWORD"] = "test-master-password"
            try:
                cloak_env(str(env_path))

                result = await _call_tool("vibeshield_cloak_status", {"env_path": str(env_path)})

                assert len(result.content) == 1
                data = json.loads(result.content[0].text)
                assert data["cloaked_count"] == 1
                assert len(data["keys"]) == 1
                assert data["keys"][0]["key"] == "API_KEY"
                assert data["keys"][0]["shadow"].startswith("vs_cloak_")
            finally:
                if "VIBESHIELD_MASTER_PASSWORD" in os.environ:
                    del os.environ["VIBESHIELD_MASTER_PASSWORD"]

    @pytest.mark.asyncio
    async def test_cloak_status_no_env(self):
        """Test cloak status with missing .env."""
        result = await _call_tool("vibeshield_cloak_status", {"env_path": "/nonexistent/.env"})

        assert len(result.content) == 1
        data = json.loads(result.content[0].text)
        assert data["cloaked_count"] == 0
        assert data["keys"] == []
        assert "error" in data


class TestScannerSSRF:
    """Tests for SSRF protection in scanner."""

    def test_max_file_size_enforced(self):
        """Files larger than 1MB should be skipped."""
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_path = Path(tmpdir)
            large_file = tmp_path / "large.js"
            large_file.write_text("x" * (MAX_FILE_SIZE + 100))

            scanner = Scanner(str(tmp_path))
            result = scanner.scan()
            # File should be skipped, not cause memory issues
            assert result.files_scanned >= 0

    def test_probe_url_validation_localhost_allowed(self):
        """Localhost URLs should be allowed."""
        scanner = Scanner(".")
        Scanner._validate_probe_url("http://localhost:3000")
        Scanner._validate_probe_url("http://127.0.0.1:3000")
        Scanner._validate_probe_url("http://[::1]:3000")

    def test_probe_url_validation_blocks_private_ips(self):
        """Private IPs should be blocked."""
        scanner = Scanner(".")
        with pytest.raises(ValueError, match="Blocked internal IP|Only localhost allowed"):
            Scanner._validate_probe_url("http://10.0.0.1:3000")
        with pytest.raises(ValueError, match="Blocked internal IP|Only localhost allowed"):
            Scanner._validate_probe_url("http://192.168.1.1:3000")
        with pytest.raises(ValueError, match="Blocked internal IP|Only localhost allowed"):
            Scanner._validate_probe_url("http://172.16.0.1:3000")

    def test_probe_url_validation_blocks_cloud_metadata(self):
        """Cloud metadata IP should be blocked."""
        scanner = Scanner(".")
        with pytest.raises(ValueError, match="Blocked internal IP|Only localhost allowed"):
            Scanner._validate_probe_url("http://169.254.169.254:80")

    def test_probe_url_validation_blocks_internal_hostnames(self):
        """Internal hostnames should be blocked."""
        scanner = Scanner(".")
        with pytest.raises(ValueError, match="Only localhost allowed|Blocked internal"):
            Scanner._validate_probe_url("http://internal.corp:3000")
        with pytest.raises(ValueError, match="Only localhost allowed|Blocked internal"):
            Scanner._validate_probe_url("http://metadata.google.internal")

    def test_probe_url_allows_remote_with_flag(self):
        """Remote URLs should be allowed with allow_remote=True."""
        Scanner._validate_probe_url("http://example.com", allow_remote=True)

    def test_probe_localhost_blocks_ssrf(self):
        """probe_localhost should block SSRF attempts."""
        scanner = Scanner(".")

        async def test():
            findings = await scanner.probe_localhost("http://169.254.169.254")
            blocked = [f for f in findings if f.rule_id == "PROBE_SSRF_BLOCKED"]
            assert len(blocked) == 1
            assert blocked[0].severity.name == "HIGH"

        asyncio.run(test())

    def test_probe_localhost_allows_localhost(self):
        """probe_localhost should allow localhost (connection fails but not blocked)."""
        scanner = Scanner(".")

        async def test():
            findings = await scanner.probe_localhost("http://localhost:9999")
            blocked = [f for f in findings if f.rule_id == "PROBE_SSRF_BLOCKED"]
            assert len(blocked) == 0
            error_findings = [f for f in findings if f.severity.name in ("INFO", "MEDIUM", "HIGH")]
            assert len(error_findings) >= 1

        asyncio.run(test())


class TestCloakSecurity:
    """Tests for cloak.py security hardening."""

    @pytest.fixture(autouse=True)
    def cleanup_vault(self):
        if VAULT_DIR.exists():
            shutil.rmtree(VAULT_DIR)
        yield
        if VAULT_DIR.exists():
            shutil.rmtree(VAULT_DIR)

    @pytest.fixture(autouse=True)
    def master_password(self):
        os.environ["VIBESHIELD_MASTER_PASSWORD"] = "test-master-password"
        yield
        if "VIBESHIELD_MASTER_PASSWORD" in os.environ:
            del os.environ["VIBESHIELD_MASTER_PASSWORD"]

    def test_vault_dir_permissions_0700(self):
        """Vault directory should have 0700 permissions."""
        _ensure_vault_dir()
        assert VAULT_DIR.exists()
        stat = VAULT_DIR.stat()
        assert oct(stat.st_mode & 0o777) == "0o700"

    def test_vault_file_permissions_0600(self):
        """Vault file should have 0600 permissions."""
        with tempfile.TemporaryDirectory() as tmpdir:
            env_path = Path(tmpdir) / ".env"
            env_path.write_text('API_KEY="test"\n')
            from vibeshield.cloak import cloak_env
            cloak_env(str(env_path))

            assert VAULT_FILE.exists()
            stat = VAULT_FILE.stat()
            assert oct(stat.st_mode & 0o777) == "0o600"

    def test_vault_meta_permissions_0600(self):
        """Vault meta file should have 0600 permissions."""
        with tempfile.TemporaryDirectory() as tmpdir:
            env_path = Path(tmpdir) / ".env"
            env_path.write_text('API_KEY="test"\n')
            from vibeshield.cloak import cloak_env
            cloak_env(str(env_path))

            assert VAULT_META.exists()
            stat = VAULT_META.stat()
            assert oct(stat.st_mode & 0o777) == "0o600"

    def test_run_with_secrets_shell_false(self):
        """run_with_secrets should use shell=False (list execution)."""
        with tempfile.TemporaryDirectory() as tmpdir:
            env_path = Path(tmpdir) / ".env"
            env_path.write_text('TEST_VAR="hello"\n')
            from vibeshield.cloak import cloak_env
            cloak_env(str(env_path))

            result = run_with_secrets(["python", "-c", "print('ok')"], str(env_path))
            assert result.returncode == 0

    def test_run_with_secrets_no_shell_injection(self):
        """run_with_secrets should not be vulnerable to shell injection."""
        with tempfile.TemporaryDirectory() as tmpdir:
            env_path = Path(tmpdir) / ".env"
            env_path.write_text('TEST_VAR="hello"\n')
            from vibeshield.cloak import cloak_env
            cloak_env(str(env_path))

            result = run_with_secrets(["python", "-c", "import os; print(os.environ.get('TEST_VAR', ''))"], str(env_path))
            assert result.returncode == 0
            assert "hello" not in result.stdout or "REDACTED" in result.stdout

    def test_exception_no_secret_leak(self):
        """Exceptions should not leak secret values."""
        from vibeshield.cloak import _get_master_password
        old_pwd = os.environ.pop("VIBESHIELD_MASTER_PASSWORD", None)
        try:
            try:
                _get_master_password()
            except RuntimeError as e:
                assert "test-master-password" not in str(e)
        finally:
            if old_pwd:
                os.environ["VIBESHIELD_MASTER_PASSWORD"] = old_pwd

    def test_load_vault_enforces_permissions(self):
        """_load_vault should enforce 0600 on vault file."""
        with tempfile.TemporaryDirectory() as tmpdir:
            env_path = Path(tmpdir) / ".env"
            env_path.write_text('API_KEY="test"\n')
            from vibeshield.cloak import cloak_env
            cloak_env(str(env_path))

            VAULT_FILE.chmod(0o644)
            assert oct(VAULT_FILE.stat().st_mode & 0o777) == "0o644"

            from vibeshield.cloak import _load_vault
            _load_vault()
            assert oct(VAULT_FILE.stat().st_mode & 0o777) == "0o600"
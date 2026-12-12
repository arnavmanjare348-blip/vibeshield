"""Tests for vibeshield.scanner module."""

import tempfile
import asyncio
from pathlib import Path
import pytest

from vibeshield.scanner import (
    Scanner,
    FrameworkDetector,
    Framework,
    StaticRules,
    Severity,
    Finding,
    scan_and_probe,
)


@pytest.fixture
def temp_project():
    """Create a temporary project structure for scanning."""
    with tempfile.TemporaryDirectory() as tmpdir:
        yield Path(tmpdir)


def write_file(project: Path, rel_path: str, content: str) -> Path:
    """Helper to write a file in the temp project."""
    file_path = project / rel_path
    file_path.parent.mkdir(parents=True, exist_ok=True)
    file_path.write_text(content)
    return file_path


class TestFrameworkDetector:
    def test_detect_nextjs(self, temp_project):
        write_file(temp_project, "package.json", '{"dependencies": {"next": "14.0.0"}}')
        write_file(temp_project, "app/page.tsx", "export default function Page() { return <div>Hi</div> }")
        content = "import { getServerSideProps } from 'next'\nexport async function getServerSideProps() { return { props: {} } }"
        frameworks = FrameworkDetector.detect(temp_project / "app/page.tsx", content)
        assert Framework.NEXTJS in frameworks

    def test_detect_fastapi(self, temp_project):
        content = "from fastapi import FastAPI\napp = FastAPI()\n@app.get('/')\ndef root(): return {'hi': 'there'}"
        write_file(temp_project, "main.py", content)
        frameworks = FrameworkDetector.detect(temp_project / "main.py", content)
        assert Framework.FASTAPI in frameworks

    def test_detect_express(self, temp_project):
        content = "const express = require('express')\nconst app = express()\napp.get('/', (req, res) => res.send('hi'))"
        write_file(temp_project, "server.js", content)
        frameworks = FrameworkDetector.detect(temp_project / "server.js", content)
        assert Framework.EXPRESS in frameworks

    def test_detect_supabase(self, temp_project):
        content = "import { createClient } from '@supabase/supabase-js'\nconst supabase = createClient(url, key)"
        write_file(temp_project, "lib/supabase.js", content)
        frameworks = FrameworkDetector.detect(temp_project / "lib/supabase.js", content)
        assert Framework.SUPABASE in frameworks

    def test_detect_stripe(self, temp_project):
        content = "const stripe = require('stripe')(process.env.STRIPE_SECRET)\nstripe.webhooks.constructEvent(...)"
        write_file(temp_project, "webhook.js", content)
        frameworks = FrameworkDetector.detect(temp_project / "webhook.js", content)
        assert Framework.STRIPE in frameworks


class TestStaticRules:
    def test_public_secret_exposure(self, temp_project):
        content = 'const config = { apiKey: process.env.NEXT_PUBLIC_API_KEY }'
        write_file(temp_project, "config.js", content)
        scanner = Scanner(str(temp_project))
        result = scanner.scan()

        findings = [f for f in result.findings if f.rule_id == "PUBLIC_SECRET_EXPOSURE"]
        assert len(findings) > 0
        assert findings[0].severity == Severity.CRITICAL

    def test_vite_secret_exposure(self, temp_project):
        content = 'const key = import.meta.env.VITE_SECRET_KEY'
        write_file(temp_project, "config.ts", content)
        scanner = Scanner(str(temp_project))
        result = scanner.scan()

        findings = [f for f in result.findings if f.rule_id == "PUBLIC_SECRET_EXPOSURE"]
        assert len(findings) > 0

    def test_missing_auth_check_nextjs(self, temp_project):
        content = '''
export async function GET(request) {
  const data = await db.query("SELECT * FROM users")
  return Response.json(data)
}
'''
        write_file(temp_project, "app/api/users/route.ts", content)
        scanner = Scanner(str(temp_project))
        result = scanner.scan()

        findings = [f for f in result.findings if f.rule_id == "MISSING_AUTH_CHECK"]
        assert len(findings) > 0
        assert findings[0].severity == Severity.HIGH

    def test_trusting_client_userid(self, temp_project):
        content = '''
export async function POST(request) {
  const body = await request.json()
  const userId = body.userId
  const data = await db.query("SELECT * FROM posts WHERE user_id = ?", [userId])
}
'''
        write_file(temp_project, "app/api/posts/route.ts", content)
        scanner = Scanner(str(temp_project))
        result = scanner.scan()

        findings = [f for f in result.findings if f.rule_id == "TRUSTING_CLIENT_ID"]
        assert len(findings) > 0
        assert findings[0].severity == Severity.HIGH

    def test_missing_rate_limit_openai(self, temp_project):
        content = '''
import openai
async function generate() {
  return await openai.chat.completions.create({ model: "gpt-4", messages: [] })
}
'''
        write_file(temp_project, "lib/ai.ts", content)
        scanner = Scanner(str(temp_project))
        result = scanner.scan()

        findings = [f for f in result.findings if f.rule_id == "MISSING_RATE_LIMIT"]
        assert len(findings) > 0
        assert findings[0].severity == Severity.HIGH

    def test_missing_stripe_signature(self, temp_project):
        content = '''
import stripe
async function handler(req, res) {
  const event = stripe.webhooks.constructEvent(req.body, sig, secret)
}
'''
        write_file(temp_project, "api/webhook.ts", content)
        scanner = Scanner(str(temp_project))
        result = scanner.scan()

        findings = [f for f in result.findings if f.rule_id == "MISSING_STRIPE_SIGNATURE"]
        assert len(findings) > 0
        assert findings[0].severity == Severity.CRITICAL

    def test_wildcard_cors_credentials(self, temp_project):
        content = '''
from fastapi.middleware.cors import CORSMiddleware
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True)
'''
        write_file(temp_project, "main.py", content)
        scanner = Scanner(str(temp_project))
        result = scanner.scan()

        findings = [f for f in result.findings if f.rule_id == "WILDCARD_CORS_CREDENTIALS"]
        assert len(findings) > 0
        assert findings[0].severity == Severity.HIGH

    def test_hardcoded_secret(self, temp_project):
        content = 'const apiKey = "sk_live_" + "abcdefghijklmnopqrstuvwxyz123456"'
        write_file(temp_project, "config.js", content)
        scanner = Scanner(str(temp_project))
        result = scanner.scan()

        findings = [f for f in result.findings if f.rule_id == "HARDCODED_SECRET"]
        assert len(findings) > 0
        assert findings[0].severity == Severity.CRITICAL

    def test_sql_injection_risk(self, temp_project):
        content = '''
@app.get("/users/{id}")
def get_user(id: str):
    cursor.execute(f"SELECT * FROM users WHERE id = {id}")
'''
        write_file(temp_project, "main.py", content)
        scanner = Scanner(str(temp_project))
        result = scanner.scan()

        findings = [f for f in result.findings if f.rule_id == "SQL_INJECTION_RISK"]
        assert len(findings) > 0

    def test_bundle_secret_exposure(self, temp_project):
        content = 'const config = { apiKey: "sk_live_" + "abcdefghijklmnopqrstuvwxyz" }'
        write_file(temp_project, ".next/server/app/page.js", content)
        scanner = Scanner(str(temp_project))
        result = scanner.scan()

        findings = [f for f in result.findings if f.rule_id == "BUNDLE_SECRET_EXPOSURE"]
        assert len(findings) > 0


class TestASTScanner:
    def test_sql_injection_ast(self, temp_project):
        content = '''
def get_user(user_id):
    cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")
'''
        write_file(temp_project, "db.py", content)
        scanner = Scanner(str(temp_project))
        result = scanner.scan()

        findings = [f for f in result.findings if f.rule_id == "SQL_INJECTION_AST"]
        assert len(findings) > 0
        assert findings[0].severity == Severity.HIGH

    def test_missing_auth_ast(self, temp_project):
        content = '''
@app.get("/api/data")
async def get_data():
    return {"data": "sensitive"}
'''
        write_file(temp_project, "main.py", content)
        scanner = Scanner(str(temp_project))
        result = scanner.scan()

        findings = [f for f in result.findings if f.rule_id == "MISSING_AUTH_AST"]
        assert len(findings) > 0


class TestScannerIntegration:
    def test_scan_multiple_files(self, temp_project):
        write_file(temp_project, "app/page.tsx", "import { getServerSideProps } from 'next'\nexport const getServerSideProps = async () => ({ props: {} })\nconst key = process.env.NEXT_PUBLIC_SECRET")
        write_file(temp_project, "lib/api.ts", 'fetch("/api/data", { headers: { "Authorization": "Bearer " + localStorage.token } })')
        write_file(temp_project, "main.py", 'from fastapi import FastAPI\napp = FastAPI()\n@app.get("/")\ndef root(): return {"hi": "there"}')

        scanner = Scanner(str(temp_project))
        result = scanner.scan()

        assert result.files_scanned >= 3
        assert len(result.findings) > 0
        assert Framework.NEXTJS in result.frameworks_detected
        assert Framework.FASTAPI in result.frameworks_detected

    def test_scan_ignores_node_modules(self, temp_project):
        write_file(temp_project, "app/page.tsx", 'const x = 1')
        write_file(temp_project, "node_modules/some-lib/index.js", 'const secret = "sk_live_abc123"')

        scanner = Scanner(str(temp_project))
        result = scanner.scan()

        # Should not find secret in node_modules
        hardcoded = [f for f in result.findings if f.rule_id == "HARDCODED_SECRET"]
        assert len(hardcoded) == 0

    def test_scan_ignores_git(self, temp_project):
        write_file(temp_project, "app/page.tsx", 'const x = 1')
        write_file(temp_project, ".git/config", '[core]\nrepositoryformatversion = 0')

        scanner = Scanner(str(temp_project))
        result = scanner.scan()

        assert result.files_scanned == 1


class TestProbeLocalhost:
    @pytest.mark.asyncio
    async def test_probe_connection_failed(self):
        scanner = Scanner(".")
        findings = await scanner.probe_localhost("http://localhost:9999")

        assert len(findings) == 1
        assert findings[0].rule_id == "PROBE_CONNECTION"
        assert findings[0].severity == Severity.INFO

    @pytest.mark.asyncio
    async def test_probe_checks_security_headers(self):
        # This would need a test server - skip for now
        pass


class TestScanAndProbe:
    @pytest.mark.asyncio
    async def test_scan_and_probe_combined(self, temp_project):
        write_file(temp_project, "app/page.tsx", 'const key = process.env.NEXT_PUBLIC_SECRET')
        result = await scan_and_probe(str(temp_project), probe_url=None)

        assert result.files_scanned >= 1
        assert len(result.findings) > 0


class TestFinding:
    def test_finding_to_dict(self):
        finding = Finding(
            id="test_1",
            title="Test",
            description="Test description",
            severity=Severity.HIGH,
            framework=Framework.NEXTJS,
            file_path="test.ts",
            line_number=10,
            code_snippet="const x = 1",
            rule_id="TEST_RULE",
            fix_prompt="Fix it",
            cwe_id="CWE-123",
        )
        d = finding.to_dict()
        assert d["id"] == "test_1"
        assert d["severity"] == "high"
        assert d["framework"] == "nextjs"
        assert d["cwe_id"] == "CWE-123"


class TestDeduplication:
    def test_dedupe_within_10_lines(self, temp_project):
        """Multiple findings for same rule in same file within 10 lines should be deduplicated."""
        # First cluster: lines 5-7 (3 matches within 3 lines) -> deduplicate to 1
        # Gap of 12 lines
        # Second match at line 19 -> should be separate finding
        content = '''
import stripe

async function handler(req, res) {
    const event = stripe.webhooks.constructEvent(req.body, sig, secret)  // line 4
    const event2 = stripe.webhooks.constructEvent(req.body, sig, secret) // line 5
    const event3 = stripe.webhooks.constructEvent(req.body, sig, secret) // line 6
    // gap of 12 lines
    // line 7
    // line 8
    // line 9
    // line 10
    // line 11
    // line 12
    // line 13
    // line 14
    // line 15
    // line 16
    // line 17
    const event4 = stripe.webhooks.constructEvent(req.body, sig, secret) // line 18
}
'''
        write_file(temp_project, "api/webhook.ts", content)
        scanner = Scanner(str(temp_project))
        result = scanner.scan()
        
        findings = [f for f in result.findings if f.rule_id == "MISSING_STRIPE_SIGNATURE"]
        # Should have 2 findings: one for lines 5-7 (clustered within 10 lines), one for line 20
        assert len(findings) == 2
        assert findings[0].line_number == 5
        assert findings[1].line_number == 20

    def test_dedupe_across_files(self, temp_project):
        """Same rule in different files should not be deduplicated."""
        content = 'const event = stripe.webhooks.constructEvent(req.body, sig, secret)'
        write_file(temp_project, "api/webhook1.ts", content)
        write_file(temp_project, "api/webhook2.ts", content)
        
        scanner = Scanner(str(temp_project))
        result = scanner.scan()
        
        findings = [f for f in result.findings if f.rule_id == "MISSING_STRIPE_SIGNATURE"]
        # Should have 2 findings, one per file
        assert len(findings) == 2
        # Compare file names only since temp paths differ
        file_names = {Path(f.file_path).name for f in findings}
        assert file_names == {"webhook1.ts", "webhook2.ts"}
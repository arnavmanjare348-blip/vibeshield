"""Static security scanner for indie pre-launch projects."""

import ast
import re
import json
import asyncio
from pathlib import Path
from typing import Dict, List, Optional, Set, Any
from dataclasses import dataclass, field
from enum import Enum
import httpx


class Severity(Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Framework(Enum):
    NEXTJS = "nextjs"
    REACT = "react"
    FASTAPI = "fastapi"
    EXPRESS = "express"
    SUPABASE = "supabase"
    CONVEX = "convex"
    STRIPE = "stripe"
    UNKNOWN = "unknown"


@dataclass
class Finding:
    id: str
    title: str
    description: str
    severity: Severity
    framework: Framework
    file_path: str
    line_number: int
    code_snippet: str
    rule_id: str
    fix_prompt: str
    cwe_id: Optional[str] = None

    def to_dict(self) -> Dict:
        return {
            "id": self.id,
            "title": self.title,
            "description": self.description,
            "severity": self.severity.value,
            "framework": self.framework.value,
            "file_path": self.file_path,
            "line_number": self.line_number,
            "code_snippet": self.code_snippet,
            "rule_id": self.rule_id,
            "fix_prompt": self.fix_prompt,
            "cwe_id": self.cwe_id,
        }


@dataclass
class ScanResult:
    findings: List[Finding] = field(default_factory=list)
    frameworks_detected: Set[Framework] = field(default_factory=set)
    files_scanned: int = 0

    def add_finding(self, finding: Finding) -> None:
        self.findings.append(finding)
        self.frameworks_detected.add(finding.framework)


class FrameworkDetector:
    PATTERNS = {
        Framework.NEXTJS: [
            r"next\.config\.js",
            r"next\.config\.ts",
            r"package\.json.*next",
            r"\.next/",
            r"getServerSideProps",
            r"getStaticProps",
            r"next/router",
            r"next/navigation",
            r"NEXT_PUBLIC_",
            r"next\.",
        ],
        Framework.REACT: [
            r"react",
            r"jsx",
            r"tsx",
            r"useState",
            r"useEffect",
            r"createRoot",
            r"VITE_",
            r"import\.meta\.env",
        ],
        Framework.FASTAPI: [
            r"fastapi",
            r"FastAPI\(",
            r"APIRouter",
            r"Depends\(",
            r"uvicorn",
        ],
        Framework.EXPRESS: [
            r"express\(",
            r"app\.get\(",
            r"app\.post\(",
            r"router\.",
            r"req\.",
            r"res\.",
        ],
        Framework.SUPABASE: [
            r"@supabase/supabase-js",
            r"createClient\(",
            r"supabase\.from\(",
            r"supabase\.auth",
        ],
        Framework.CONVEX: [
            r"convex",
            r"ConvexReactClient",
            r"useQuery\(",
            r"useMutation\(",
            r"convex/.*\.ts",
        ],
        Framework.STRIPE: [
            r"stripe\(",
            r"stripe\.webhooks",
            r"stripe\.checkout",
            r"stripe\.customers",
            r"STRIPE_SECRET",
        ],
    }

    @classmethod
    def detect(cls, file_path: Path, content: str) -> Set[Framework]:
        detected = set()
        for framework, patterns in cls.PATTERNS.items():
            for pattern in patterns:
                if re.search(pattern, content, re.IGNORECASE):
                    detected.add(framework)
                    break
        return detected


class StaticRules:
    RULES = [
        {
            "id": "PUBLIC_SECRET_EXPOSURE",
            "title": "Private key exposed in public env var",
            "description": "Secret keys found in NEXT_PUBLIC_*, VITE_*, or REACT_APP_* variables which are bundled client-side",
            "severity": Severity.CRITICAL,
            "frameworks": [Framework.NEXTJS, Framework.REACT],
            "patterns": [
                r"(NEXT_PUBLIC_|VITE_|REACT_APP_).*(SECRET|KEY|TOKEN|PASSWORD|PRIVATE)",
                r"(NEXT_PUBLIC_|VITE_|REACT_APP_).*(API_KEY|ACCESS_TOKEN|CLIENT_SECRET)",
            ],
            "cwe": "CWE-798",
            "fix": "Move secret to server-only env var (no NEXT_PUBLIC_/VITE_ prefix). Use server-side API routes to access secrets.",
        },
        {
            "id": "BUNDLE_SECRET_EXPOSURE",
            "title": "Secrets in build output bundles",
            "description": "Secret-like patterns found in .next/, dist/, or build/ directories",
            "severity": Severity.CRITICAL,
            "frameworks": [Framework.NEXTJS, Framework.REACT],
            "patterns": [
                r"""(api[_-]?key|secret|token|password|private[_-]?key|apiKey|API_KEY|secretKey|accessToken)['"]?\s*[:=]\s*['"][a-zA-Z0-9_\-]{20,}['"]""",
                r"""(api[_-]?key|secret|token|password|private[_-]?key|apiKey|API_KEY|secretKey|accessToken)['"]?\s*[:=]\s*['"][a-zA-Z0-9_\-]{8,}['"]\s*\+\s*['"][a-zA-Z0-9_\-]{8,}['"]""",
            ],
            "cwe": "CWE-522",
            "fix": "Ensure secrets are not imported in client components. Use server-only modules. Run 'next build' and scan .next/ before deploy.",
        },
        {
            "id": "MISSING_AUTH_CHECK",
            "title": "API route missing authentication",
            "description": "API route or Server Action lacks auth validation before accessing protected resources",
            "severity": Severity.HIGH,
            "frameworks": [Framework.NEXTJS, Framework.FASTAPI, Framework.EXPRESS],
            "patterns": [
                r"export async function (GET|POST|PUT|DELETE|PATCH)\([^)]*\)\s*\{[^}]*(?!auth|session|user|verify)",
                r"@app\.(get|post|put|delete|patch)\([^)]*\)[^@]*async def[^:]*:(?!.*Depends\(.*auth)",
                r"app\.(get|post|put|delete|patch)\([^)]*\)[^{]*\{[^}]*(?!req\.user|req\.session|authenticate)",
            ],
            "cwe": "CWE-306",
            "fix": "Add authentication middleware/dependency. Verify session/user before accessing data. Use NextAuth, Clerk, or custom auth.",
        },
        {
            "id": "TRUSTING_CLIENT_ID",
            "title": "Trusting client-supplied userId/ownerId",
            "description": "Code uses userId, ownerId, or similar from request body/query without verifying ownership",
            "severity": Severity.HIGH,
            "frameworks": [Framework.NEXTJS, Framework.FASTAPI, Framework.EXPRESS, Framework.SUPABASE, Framework.CONVEX],
            "patterns": [
                r"(userId|ownerId|accountId|organizationId)\s*[:=]\s*(req\.body|request\.body|request\.json|params\[|query\[|searchParams\.get|body\.)",
                r"""\.eq\(['"]userId['"]\s*,\s*(req\.body|request\.body|params\[|query\[)""",
            ],
            "cwe": "CWE-639",
            "fix": "Derive userId from authenticated session, not client input. Use row-level security (RLS) in Supabase. Verify ownership server-side.",
        },
        {
            "id": "MISSING_RATE_LIMIT",
            "title": "AI/LLM endpoint missing rate limiting",
            "description": "OpenAI/Anthropic/LLM API calls without rate limiting - vulnerable to abuse and cost runaway",
            "severity": Severity.HIGH,
            "frameworks": [Framework.NEXTJS, Framework.FASTAPI, Framework.EXPRESS],
            "patterns": [
                r"(openai|anthropic|groq|together|cohere|replicate)\.(?:chat\.completions|completions|embeddings|images|messages)\.create\s*[\({]",
                r"openai\.ChatCompletion\.create\s*[\({]",
                r"anthropic\.messages\.create\s*[\({]",
            ],
            "cwe": "CWE-770",
            "fix": "Add rate limiting per user/IP. Use Redis token bucket or Upstash Ratelimit. Set max requests/minute. Log and alert on anomalies.",
        },
        {
            "id": "MISSING_STRIPE_SIGNATURE",
            "title": "Stripe webhook missing signature verification",
            "description": "Stripe webhook handler does not verify stripe-signature header - allows forged events",
            "severity": Severity.CRITICAL,
            "frameworks": [Framework.STRIPE, Framework.NEXTJS, Framework.FASTAPI, Framework.EXPRESS],
            "patterns": [
                r"stripe\.webhooks\.constructEvent",
                r"stripe\.Webhook\.construct_event",
                r"/webhook.*stripe",
                r"stripe.*webhook",
            ],
            "negative_patterns": [
                r"constructEvent\([^)]*signature",
                r"verifySignature",
                r"stripe-signature",
            ],
            "cwe": "CWE-345",
            "fix": "Always verify webhook signature: const event = stripe.webhooks.constructEvent(payload, sigHeader, webhookSecret). Use raw body parser.",
        },
        {
            "id": "WILDCARD_CORS_CREDENTIALS",
            "title": "Wildcard CORS with credentials",
            "description": "CORS configured with origin: '*' and credentials: true - invalid and dangerous",
            "severity": Severity.HIGH,
            "frameworks": [Framework.FASTAPI, Framework.EXPRESS, Framework.NEXTJS],
            "patterns": [
                r"""allow_origins\s*=\s*\[?\s*['"]\*['"]""",
                r"""origin:\s*['"]\*['"].*credentials:\s*true""",
                r"""cors\(\{\s*origin:\s*['"]\*['"].*credentials:\s*true""",
            ],
            "cwe": "CWE-942",
            "fix": "Specify exact allowed origins. Never use '*' with credentials. Use allow_origins=['https://yourdomain.com'].",
        },
        {
            "id": "SQL_INJECTION_RISK",
            "title": "Potential SQL injection via string interpolation",
            "description": "Database queries using string formatting/f-strings with user input",
            "severity": Severity.HIGH,
            "frameworks": [Framework.FASTAPI, Framework.EXPRESS, Framework.NEXTJS],
            "patterns": [
                r"""(execute|query|raw)\s*\(\s*f['"]""",
                r"""\.format\(.*req\.|request\.|params\[|body\[""",
                r"""\%.*req\.|request\.|params\[|body\[""",
            ],
            "cwe": "CWE-89",
            "fix": "Use parameterized queries/ORM. Never interpolate user input into SQL. Use ? or %s placeholders.",
        },
        {
            "id": "HARDCODED_SECRET",
            "title": "Hardcoded secret in source code",
            "description": "API keys, passwords, tokens hardcoded in source files",
            "severity": Severity.CRITICAL,
            "frameworks": list(Framework),
            "patterns": [
                r"""(api[_-]?key|secret[_-]?key|access[_-]?token|password|apiKey|API_KEY|secretKey|accessToken)\s*[:=]\s*['"][a-zA-Z0-9_\-]{20,}['"]""",
                r"(sk_|pk_|rk_|whsec_)[a-zA-Z0-9]{24,}",
                r"""(api[_-]?key|secret[_-]?key|access[_-]?token|password|apiKey|API_KEY|secretKey|accessToken)\s*[:=]\s*['"][a-zA-Z0-9_\-]{8,}['"]\s*\+\s*['"][a-zA-Z0-9_\-]{8,}['"]""",
            ],
            "cwe": "CWE-798",
            "fix": "Move all secrets to environment variables. Use vibeshield cloak to manage. Never commit secrets to git.",
        },
    ]

    @classmethod
    def scan_file(cls, file_path: Path, content: str, frameworks: Set[Framework]) -> List[Finding]:
        findings = []
        lines = content.splitlines()

        for rule in cls.RULES:
            if frameworks and not any(f in frameworks for f in rule["frameworks"]):
                if Framework.UNKNOWN not in rule["frameworks"]:
                    continue

            # Collect all matching line numbers across all patterns for this rule
            matches = []  # list of (line_num, line_content)
            for pattern in rule["patterns"]:
                for i, line in enumerate(lines):
                    if re.search(pattern, line, re.IGNORECASE):
                        skip = False
                        if "negative_patterns" in rule:
                            for neg in rule["negative_patterns"]:
                                if re.search(neg, line, re.IGNORECASE):
                                    skip = True
                                    break
                            if skip:
                                continue
                            matches.append((i + 1, line))
                        else:
                            matches.append((i + 1, line))

            # Deduplicate exact line matches (same line matched by multiple patterns)
            unique_matches = []
            seen_lines = set()
            for line_num, line in matches:
                if line_num not in seen_lines:
                    seen_lines.add(line_num)
                    unique_matches.append((line_num, line))

            # Deduplicate nearby lines: group by 10-line windows, keep earliest in each window
            if not unique_matches:
                continue
            
            unique_matches.sort(key=lambda x: x[0])  # Sort by line number
            deduped_matches = []
            window_start = unique_matches[0][0]
            window_first = unique_matches[0]
            
            for line_num, line in unique_matches[1:]:
                if line_num - window_start <= 10:
                    # Within same 10-line window, keep earliest (already sorted)
                    pass  # Don't add, keep the first in window
                else:
                    # New window - keep earliest from previous window
                    deduped_matches.append(window_first)
                    window_start = line_num
                    window_first = (line_num, line)
            
            # Don't forget the last window
            if window_first:
                deduped_matches.append(window_first)

            # Create findings from deduplicated matches
            for line_num, line in deduped_matches:
                finding = Finding(
                    id=f"{rule['id']}_{file_path.name}_{line_num - 1}",
                    title=rule["title"],
                    description=rule["description"],
                    severity=rule["severity"],
                    framework=next(iter(frameworks)) if frameworks else Framework.UNKNOWN,
                    file_path=str(file_path),
                    line_number=line_num,
                    code_snippet=line.strip()[:200],
                    rule_id=rule["id"],
                    fix_prompt=cls._generate_fix_prompt(rule, line.strip()),
                    cwe_id=rule.get("cwe"),
                )
                findings.append(finding)
        return findings

    @staticmethod
    def _generate_fix_prompt(rule: Dict, code: str) -> str:
        return f"""Fix for {rule['id']}:
Issue: {rule['description']}
Code: {code}
Solution: {rule['fix']}
Apply this fix and verify with vibeshield scan."""


class ASTScanner:
    @staticmethod
    def scan_python(file_path: Path, content: str, frameworks: Set[Framework]) -> List[Finding]:
        findings = []
        try:
            tree = ast.parse(content)
        except SyntaxError:
            return findings

        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                findings.extend(ASTScanner._check_call(node, file_path, content))
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                findings.extend(ASTScanner._check_function(node, file_path, content))

        return findings

    @staticmethod
    def _check_call(node: ast.Call, file_path: Path, content: str) -> List[Finding]:
        findings = []
        lines = content.splitlines()

        if isinstance(node.func, ast.Attribute):
            attr = node.func.attr
            if attr in ("execute", "raw", "query") and node.args:
                arg = node.args[0]
                if isinstance(arg, ast.JoinedStr) or (isinstance(arg, ast.Call) and getattr(arg.func, 'attr', '') == 'format'):
                    line_no = node.lineno
                    snippet = lines[line_no - 1].strip() if line_no <= len(lines) else ""
                    findings.append(Finding(
                        id=f"SQL_INJECTION_AST_{file_path.name}_{line_no}",
                        title="Potential SQL injection via string interpolation",
                        description="Database query uses f-string or .format() with user input",
                        severity=Severity.HIGH,
                        framework=Framework.FASTAPI,
                        file_path=str(file_path),
                        line_number=line_no,
                        code_snippet=snippet[:200],
                        rule_id="SQL_INJECTION_AST",
                        fix_prompt="Use parameterized queries: cursor.execute('SELECT * FROM users WHERE id = %s', [user_id])",
                        cwe_id="CWE-89",
                    ))

        return findings

    @staticmethod
    def _check_function(node: ast.FunctionDef, file_path: Path, content: str) -> List[Finding]:
        findings = []
        lines = content.splitlines()

        has_auth = False
        is_route = False
        for decorator in node.decorator_list:
            if isinstance(decorator, ast.Name) and decorator.id in ("login_required", "auth_required", "requires_auth"):
                has_auth = True
            elif isinstance(decorator, ast.Call) and hasattr(decorator.func, 'id'):
                if decorator.func.id in ("Depends", "depends"):
                    has_auth = True
            # Check for FastAPI route decorators: @app.get, @app.post, @router.get, etc.
            elif isinstance(decorator, ast.Call) and isinstance(decorator.func, ast.Attribute):
                if decorator.func.attr in ("get", "post", "put", "delete", "patch", "head", "options", "trace"):
                    is_route = True
            elif isinstance(decorator, ast.Attribute):
                if decorator.attr in ("get", "post", "put", "delete", "patch", "head", "options", "trace"):
                    is_route = True

        if is_route and not has_auth:
            line_no = node.lineno
            snippet = lines[line_no - 1].strip() if line_no <= len(lines) else ""
            findings.append(Finding(
                id=f"MISSING_AUTH_AST_{file_path.name}_{line_no}",
                title="API endpoint missing authentication",
                description=f"FastAPI route {node.name} lacks auth dependency/decorator",
                severity=Severity.MEDIUM,
                framework=Framework.FASTAPI,
                file_path=str(file_path),
                line_number=line_no,
                code_snippet=snippet[:200],
                rule_id="MISSING_AUTH_AST",
                fix_prompt="Add Depends(get_current_user) or similar auth dependency to endpoint",
                cwe_id="CWE-306",
            ))

        return findings


MAX_FILE_SIZE = 1_000_000  # 1 MB


class Scanner:
    def __init__(self, root_path: str = "."):
        self.root = Path(root_path).resolve()
        self.result = ScanResult()

    def scan(self) -> ScanResult:
        self.result = ScanResult()
        self._scan_files()
        return self.result

    def _scan_files(self) -> None:
        extensions = {".js", ".jsx", ".ts", ".tsx", ".py", ".json", ".yaml", ".yml"}
        ignore_dirs = {".git", "node_modules", "__pycache__", "dist", "build", ".vibeshield", "venv", ".venv"}

        for file_path in self.root.rglob("*"):
            if file_path.is_file() and file_path.suffix in extensions:
                if any(part in ignore_dirs for part in file_path.parts):
                    continue

                try:
                    stat = file_path.stat()
                    if stat.st_size > MAX_FILE_SIZE:
                        continue  # Skip large files
                    content = file_path.read_text(encoding="utf-8", errors="ignore")
                except Exception:
                    continue

                self.result.files_scanned += 1
                frameworks = FrameworkDetector.detect(file_path, content)

                findings = StaticRules.scan_file(file_path, content, frameworks)
                for f in findings:
                    self.result.add_finding(f)

                if Framework.FASTAPI in frameworks or file_path.suffix == ".py":
                    ast_findings = ASTScanner.scan_python(file_path, content, frameworks)
                    for f in ast_findings:
                        self.result.add_finding(f)

    @staticmethod
    def _validate_probe_url(url: str, allow_remote: bool = False) -> str:
        """Validate probe URL to prevent SSRF. Only allow localhost unless explicitly allowed."""
        from urllib.parse import urlparse
        import ipaddress

        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https"):
            raise ValueError("Only http/https URLs allowed")

        hostname = parsed.hostname or ""
        if not hostname:
            raise ValueError("Missing hostname")

        # Allow localhost variants
        allowed_hosts = {"localhost", "127.0.0.1", "::1", "[::1]"}
        if hostname.lower() in allowed_hosts:
            return url

        if allow_remote:
            return url

        # Block private/internal ranges
        try:
            ip = ipaddress.ip_address(hostname)
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
                raise ValueError(f"Blocked internal IP: {hostname}")
        except ValueError:
            # Not an IP, could be a hostname - block if it looks like internal
            if hostname.endswith((".local", ".internal", ".corp", ".lan")):
                raise ValueError(f"Blocked internal hostname: {hostname}")
            # Could add DNS resolution here if needed, but for safety block unknown hosts
            raise ValueError(f"Only localhost allowed unless --allow-remote: {hostname}")

        return url

    async def probe_localhost(self, url: str = "http://localhost:3000", allow_remote: bool = False) -> List[Finding]:
        findings = []
        try:
            self._validate_probe_url(url, allow_remote)
        except ValueError as e:
            findings.append(Finding(
                id="PROBE_SSRF_BLOCKED",
                title="SSRF protection: blocked probe URL",
                description=str(e),
                severity=Severity.HIGH,
                framework=Framework.UNKNOWN,
                file_path=url,
                line_number=0,
                code_snippet="",
                rule_id="PROBE_SSRF_BLOCKED",
                fix_prompt="Use --allow-remote flag to probe non-localhost URLs (not recommended).",
            ))
            return findings

        async with httpx.AsyncClient(timeout=10.0, follow_redirects=True, max_redirects=3) as client:
            try:
                resp = await client.get(url)
                findings.extend(self._check_security_headers(resp, url))
                findings.extend(await self._check_api_endpoints(client, url))
            except httpx.ConnectError:
                findings.append(Finding(
                    id="PROBE_CONNECTION_FAILED",
                    title="Cannot connect to localhost",
                    description=f"Failed to connect to {url}. Is the dev server running?",
                    severity=Severity.INFO,
                    framework=Framework.UNKNOWN,
                    file_path="localhost",
                    line_number=0,
                    code_snippet="",
                    rule_id="PROBE_CONNECTION",
                    fix_prompt="Start your dev server (npm run dev, uvicorn main:app, etc.) before running probe.",
                ))
            except httpx.TooManyRedirects:
                findings.append(Finding(
                    id="PROBE_TOO_MANY_REDIRECTS",
                    title="Too many redirects",
                    description=f"Probe to {url} exceeded redirect limit",
                    severity=Severity.MEDIUM,
                    framework=Framework.UNKNOWN,
                    file_path=url,
                    line_number=0,
                    code_snippet="",
                    rule_id="PROBE_TOO_MANY_REDIRECTS",
                    fix_prompt="Check for redirect loops in your dev server.",
                ))
            except Exception as e:
                findings.append(Finding(
                    id="PROBE_ERROR",
                    title="Probe error",
                    description=str(e),
                    severity=Severity.INFO,
                    framework=Framework.UNKNOWN,
                    file_path="localhost",
                    line_number=0,
                    code_snippet="",
                    rule_id="PROBE_ERROR",
                    fix_prompt="Check network and server status.",
                ))
        return findings

    def _check_security_headers(self, resp: httpx.Response, url: str) -> List[Finding]:
        findings = []
        headers = {k.lower(): v for k, v in resp.headers.items()}

        required_headers = {
            "x-frame-options": ("Missing X-Frame-Options", "clickjacking protection"),
            "x-content-type-options": ("Missing X-Content-Type-Options", "MIME sniffing protection"),
            "referrer-policy": ("Missing Referrer-Policy", "referrer leakage"),
            "permissions-policy": ("Missing Permissions-Policy", "feature policy"),
        }

        for header, (title, desc) in required_headers.items():
            if header not in headers:
                findings.append(Finding(
                    id=f"MISSING_HEADER_{header.upper()}",
                    title=title,
                    description=f"{desc} - header not present in response",
                    severity=Severity.MEDIUM,
                    framework=Framework.UNKNOWN,
                    file_path=url,
                    line_number=0,
                    code_snippet="",
                    rule_id="MISSING_SECURITY_HEADER",
                    fix_prompt=f"Add {header} header to your server/framework config. Example: {header}: DENY",
                ))

        csp = headers.get("content-security-policy", "")
        if not csp:
            findings.append(Finding(
                id="MISSING_CSP",
                title="Missing Content-Security-Policy",
                description="No CSP header - vulnerable to XSS and injection attacks",
                severity=Severity.HIGH,
                framework=Framework.UNKNOWN,
                file_path=url,
                line_number=0,
                code_snippet="",
                rule_id="MISSING_CSP",
                fix_prompt="Add CSP header: Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'",
            ))

        hsts = headers.get("strict-transport-security", "")
        if not hsts and url.startswith("https"):
            findings.append(Finding(
                id="MISSING_HSTS",
                title="Missing HSTS header",
                description="Strict-Transport-Security not set on HTTPS site",
                severity=Severity.MEDIUM,
                framework=Framework.UNKNOWN,
                file_path=url,
                line_number=0,
                code_snippet="",
                rule_id="MISSING_HSTS",
                fix_prompt="Add HSTS: Strict-Transport-Security: max-age=31536000; includeSubDomains",
            ))

        return findings

    async def _check_api_endpoints(self, client: httpx.AsyncClient, base_url: str) -> List[Finding]:
        findings = []
        common_paths = [
            "/api/users", "/api/auth", "/api/data", "/api/health",
            "/api/webhooks/stripe", "/api/ai", "/api/chat",
        ]

        for path in common_paths:
            try:
                resp = await client.get(f"{base_url}{path}", timeout=5.0)
                if resp.status_code == 200:
                    findings.append(Finding(
                        id=f"UNAUTH_API_{path.replace('/', '_')}",
                        title=f"Unauthenticated API endpoint: {path}",
                        description=f"GET {path} returns 200 without authentication",
                        severity=Severity.HIGH,
                        framework=Framework.UNKNOWN,
                        file_path=f"{base_url}{path}",
                        line_number=0,
                        code_snippet="",
                        rule_id="UNAUTHENTICATED_API",
                        fix_prompt=f"Add authentication middleware to {path}. Require valid session/token.",
                    ))
            except Exception:
                pass

        return findings


async def scan_and_probe(root: str = ".", probe_url: Optional[str] = None) -> ScanResult:
    scanner = Scanner(root)
    result = scanner.scan()

    if probe_url:
        probe_findings = await scanner.probe_localhost(probe_url)
        for f in probe_findings:
            result.add_finding(f)

    return result
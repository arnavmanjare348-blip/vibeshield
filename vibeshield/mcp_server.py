"""MCP server for vibeshield - enables AI coding agents to self-audit."""

import json
from typing import Any, Dict, List, Optional

from mcp.server import Server
from mcp.server.stdio import stdio_server
from mcp.types import Tool, TextContent, ListToolsResult, CallToolResult
from pydantic import BaseModel

from .cloak import list_cloaked
from .scanner import Scanner
from .reporter import generate_report


class ScanParams(BaseModel):
    path: str = "."
    probe_url: Optional[str] = None


class CloakStatusParams(BaseModel):
    env_path: str = ".env"


async def _list_tools() -> ListToolsResult:
    return ListToolsResult(tools=[
        Tool(
            name="vibeshield_scan",
            description="Run security scan on a project. Returns Launch Readiness Score (0-100), grade, and detailed findings with AI fix prompts.",
            inputSchema=ScanParams.model_json_schema(),
        ),
        Tool(
            name="vibeshield_cloak_status",
            description="Check which .env secrets are cloaked (hidden from AI agents) and show their shadow tokens.",
            inputSchema=CloakStatusParams.model_json_schema(),
        ),
    ])


async def _call_tool(name: str, arguments: Dict[str, Any]) -> CallToolResult:
    if name == "vibeshield_scan":
        params = ScanParams(**arguments)
        scanner = Scanner(params.path)
        result = scanner.scan()

        if params.probe_url:
            probe_findings = await scanner.probe_localhost(params.probe_url)
            for f in probe_findings:
                result.add_finding(f)

        report = generate_report(result)
        return CallToolResult(content=[TextContent(type="text", text=json.dumps({
            "score": report.score,
            "grade": report.grade,
            "summary": report.summary,
            "total_findings": report.total_findings,
            "by_severity": report.by_severity,
            "findings": report.findings,
            "recommendations": report.recommendations,
        }, indent=2))])

    elif name == "vibeshield_cloak_status":
        params = CloakStatusParams(**arguments)
        try:
            cloaked = list_cloaked(params.env_path)
            return CallToolResult(content=[TextContent(type="text", text=json.dumps({
                "cloaked_count": len(cloaked),
                "keys": [{"key": k, "shadow": v} for k, v in cloaked.items()],
            }, indent=2))])
        except FileNotFoundError:
            return CallToolResult(content=[TextContent(type="text", text=json.dumps({
                "cloaked_count": 0,
                "keys": [],
                "error": "No .env file found",
            }, indent=2))])

    else:
        raise ValueError(f"Unknown tool: {name}")


mcp_app = Server(
    "vibeshield",
    on_list_tools=_list_tools,
    on_call_tool=_call_tool,
)


async def main():
    async with stdio_server() as (read_stream, write_stream):
        await mcp_app.run(read_stream, write_stream, mcp_app.create_initialization_options())


if __name__ == "__main__":
    import asyncio
    asyncio.run(main())
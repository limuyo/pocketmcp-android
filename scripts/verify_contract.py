#!/usr/bin/env python3
"""PocketMCP Android v2.1.0 mechanical contract & invariant verifier.

Stdlib-only (Python 3.11+). Usage:
    python3 scripts/verify_contract.py [--root <repo_dir>] [--json]
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Callable

EXPECTED_VERSION = "2.1.0"
EXPECTED_VERSION_CODE = "3"
EXPECTED_PUBLIC_BASE = "https://mcp.limuyo.loc.cc"
EXPECTED_PUBLIC_MCP_URL = "https://mcp.limuyo.loc.cc/mcp"
EXPECTED_TOKEN_PLACEHOLDER = "<YOUR_ACCESS_TOKEN>"
README_MAX_BYTES = 900

EXPECTED_KNOWN_TOOLS = {
    "fs_list",
    "fs_tree",
    "fs_read",
    "fs_batch_read",
    "fs_stat",
    "fs_search",
    "fs_search_batch",
    "fs_write",
    "fs_patch",
    "fs_mkdir",
    "fs_move",
    "fs_copy",
    "fs_zip",
    "fs_delete",
    "phone_status",
    "phone_storage",
    "phone_device_spec",
    "phone_notify",
    "phone_clipboard_get",
    "phone_clipboard_set",
    "phone_open_url",
    "phone_vibrate",
    "app_list",
    "app_launch",
    "ui_tree",
    "ui_action",
    "ui_wait_for",
    "system_cmd",
}

EXPECTED_HIGH_IMPACT_TOOLS = {
    "fs_delete",
    "app_launch",
    "ui_action",
    "ui_wait_for",
    "phone_open_url",
    "system_cmd",
}

EXPECTED_WELL_KNOWN_ROUTES = (
    "/.well-known/oauth-protected-resource",
    "/.well-known/oauth-protected-resource/mcp",
    "/.well-known/oauth-authorization-server",
    "/.well-known/oauth-authorization-server/mcp",
    "/.well-known/openid-configuration",
)

EMOJI_RE = re.compile(
    "["
    "\U0001F300-\U0001FAFF"
    "\U0001F000-\U0001F02F"
    "\U0001F0A0-\U0001F0FF"
    "\u2600-\u26FF"
    "\u2700-\u27BF"
    "\uFE0F"
    "]"
)


def read_text(root: Path, rel: str) -> str:
    p = root / rel
    if not p.is_file():
        raise FileNotFoundError(f"missing file: {rel}")
    return p.read_text(encoding="utf-8")


def extract_brace_block(text: str, start_idx: int, open_ch: str = "{", close_ch: str = "}") -> str:
    pos = text.find(open_ch, start_idx)
    if pos == -1:
        return ""
    depth = 0
    in_str = False
    esc = False
    for i in range(pos, len(text)):
        ch = text[i]
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return text[pos : i + 1]
    return ""


def split_top_level_args(paren_block: str) -> list[str]:
    if not (paren_block.startswith("(") and paren_block.endswith(")")):
        return []
    inner = paren_block[1:-1]
    parts: list[str] = []
    buf: list[str] = []
    depth = 0
    in_str = False
    esc = False
    for ch in inner:
        if in_str:
            buf.append(ch)
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
            buf.append(ch)
        elif ch in "([{":
            depth += 1
            buf.append(ch)
        elif ch in ")]}":
            depth -= 1
            buf.append(ch)
        elif ch == "," and depth == 0:
            parts.append("".join(buf).strip())
            buf = []
        else:
            buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    return parts


def extract_kotlin_string_set(text: str, symbol: str) -> set[str]:
    m = re.search(rf"\b{re.escape(symbol)}\s*=\s*setOf\s*\(", text)
    if not m:
        return set()
    block = extract_brace_block(text, m.start(), "(", ")")
    return set(re.findall(r'"([a-z0-9_]+)"', block))


def extract_list_tools(text: str) -> set[str]:
    m = re.search(r"fun\s+listTools\s*\([^)]*\)", text)
    if not m:
        return set()
    tail = text[m.end() :]
    eq_idx = tail.find("listOf(")
    brace_idx = tail.find("{")
    if eq_idx != -1 and (brace_idx == -1 or eq_idx < brace_idx):
        block = extract_brace_block(text, m.end() + eq_idx, "(", ")")
    else:
        block = extract_brace_block(text, m.end(), "{", "}")
    names = set(re.findall(r'"name"\s+to\s+"([a-z0-9_]+)"', block))
    names |= set(re.findall(r'toolSchema\(\s*(?:name\s*=\s*)?"([a-z0-9_]+)"', block))
    names |= set(re.findall(r'toolSpec\(\s*(?:name\s*=\s*)?"([a-z0-9_]+)"', block))
    names |= set(re.findall(r'tool\(\s*(?:name\s*=\s*)?"([a-z0-9_]+)"', block))
    return names


def extract_dispatch_tools(text: str) -> set[str]:
    m = re.search(r"fun\s+dispatchTool\s*\([^)]*\)", text)
    if not m:
        return set()
    block = extract_brace_block(text, m.end(), "{", "}")
    return set(re.findall(r'^\s*"([a-z0-9_]+)"\s*->', block, flags=re.MULTILINE))


def run_checks(root: Path) -> list[dict[str, str]]:
    checks: list[tuple[str, Callable[[], tuple[bool, str]]]] = []

    def add(check_id: str, fn: Callable[[], tuple[bool, str]]) -> None:
        checks.append((check_id, fn))

    gradle_path = "app/build.gradle.kts"
    tool_exec_path = "app/src/main/java/cc/limuyo/pocketmcp/tools/ToolExecutor.kt"
    server_path = "app/src/main/java/cc/limuyo/pocketmcp/mcp/McpHttpServer.kt"
    security_path = "app/src/main/java/cc/limuyo/pocketmcp/security/SecurityStore.kt"
    tunnel_path = "app/src/main/java/cc/limuyo/pocketmcp/service/CloudflaredManager.kt"
    ui_path = "app/src/main/java/cc/limuyo/pocketmcp/ui/MainActivity.kt"
    models_path = "app/src/main/java/cc/limuyo/pocketmcp/model/Models.kt"
    service_path = "app/src/main/java/cc/limuyo/pocketmcp/service/PocketMcpService.kt"
    readme_path = "README.md"
    ci_path = ".github/workflows/build-apk.yml"

    def chk_version_gradle() -> tuple[bool, str]:
        t = read_text(root, gradle_path)
        has_code = bool(re.search(rf"\bversionCode\s*=\s*{EXPECTED_VERSION_CODE}\b", t))
        has_name = bool(re.search(rf'\bversionName\s*=\s*"{re.escape(EXPECTED_VERSION)}"', t))
        ok = has_code and has_name
        return ok, f"versionCode={EXPECTED_VERSION_CODE} ({has_code}), versionName={EXPECTED_VERSION} ({has_name})"

    def chk_version_server() -> tuple[bool, str]:
        t = read_text(root, server_path)
        has_new = f'"{EXPECTED_VERSION}"' in t
        has_old = '"2.0.0"' in t
        ok = has_new and not has_old
        return ok, f'McpHttpServer has "{EXPECTED_VERSION}"={has_new}, stale "2.0.0"={has_old}'

    def chk_known_tools() -> tuple[bool, str]:
        t = read_text(root, tool_exec_path)
        actual = extract_kotlin_string_set(t, "KNOWN_TOOLS")
        missing = sorted(EXPECTED_KNOWN_TOOLS - actual)
        extra = sorted(actual - EXPECTED_KNOWN_TOOLS)
        ok = actual == EXPECTED_KNOWN_TOOLS and len(actual) == 28
        return ok, f"count={len(actual)}/28, missing={missing}, extra={extra}"

    def chk_tool_three_way_parity() -> tuple[bool, str]:
        t = read_text(root, tool_exec_path)
        known = extract_kotlin_string_set(t, "KNOWN_TOOLS")
        listed = extract_list_tools(t)
        dispatched = extract_dispatch_tools(t)
        ok = known == listed == dispatched == EXPECTED_KNOWN_TOOLS
        return (
            ok,
            f"KNOWN={len(known)}, listTools={len(listed)}, dispatchTool={len(dispatched)}, "
            f"list_diff={sorted(known ^ listed)}, dispatch_diff={sorted(known ^ dispatched)}",
        )

    def chk_high_impact_tools() -> tuple[bool, str]:
        t = read_text(root, tool_exec_path)
        actual = extract_kotlin_string_set(t, "HIGH_IMPACT_TOOLS")
        ok = actual == EXPECTED_HIGH_IMPACT_TOOLS
        return ok, f"count={len(actual)}/6, diff={sorted(actual ^ EXPECTED_HIGH_IMPACT_TOOLS)}"

    def chk_ui_action_long_click() -> tuple[bool, str]:
        t = read_text(root, tool_exec_path)
        m = re.search(r'"ui_action".{0,1200}', t, flags=re.DOTALL)
        ok = bool(m and "long_click" in m.group(0))
        return ok, f"ui_action schema mentions long_click={ok}"

    def chk_mcp_head_handler() -> tuple[bool, str]:
        t = read_text(root, server_path)
        ok = bool('"HEAD"' in t and '"/mcp"' in t)
        return ok, f"HEAD /mcp handler present={ok}"

    def chk_mcp_protocol_version() -> tuple[bool, str]:
        t = read_text(root, server_path)
        ok = "MCP-Protocol-Version" in t
        return ok, f"MCP-Protocol-Version present={ok}"

    def chk_mcp_www_authenticate() -> tuple[bool, str]:
        t = read_text(root, server_path)
        ok = "WWW-Authenticate" in t and "401" in t
        return ok, f"WWW-Authenticate on 401 present={ok}"

    def chk_mcp_well_known_routes() -> tuple[bool, str]:
        t = read_text(root, server_path)
        missing = [r for r in EXPECTED_WELL_KNOWN_ROUTES if r not in t]
        return not missing, f"missing={missing}" if missing else "all 5 .well-known routes present"

    def chk_mcp_streaming_and_tcp() -> tuple[bool, str]:
        t = read_text(root, server_path)
        checks_map = {
            "X-Accel-Buffering: no": "X-Accel-Buffering: no" in t,
            "tcpNoDelay = true": bool(re.search(r"tcpNoDelay\s*=\s*true", t)),
            "keep_alive_120s": ("120_000" in t or "120000" in t),
            "notifications/progress": "notifications/progress" in t,
            "MAX_GLOBAL_SSE_STREAMS": "MAX_GLOBAL_SSE_STREAMS" in t,
        }
        missing = [k for k, v in checks_map.items() if not v]
        return not missing, f"missing={missing}" if missing else "all streaming/TCP invariants present"

    def chk_mcp_csp_and_cors() -> tuple[bool, str]:
        t = read_text(root, server_path)
        bad_csp = "form-action 'self'" in t
        has_expose = "Access-Control-Expose-Headers" in t
        ok = (not bad_csp) and has_expose
        return ok, f"no_form_action_self={not bad_csp}, Access-Control-Expose-Headers={has_expose}"

    def chk_security_store() -> tuple[bool, str]:
        t = read_text(root, security_path)
        required = [
            "OAUTH_REFRESH_GRACE_MS",
            "MessageDigest.isEqual",
            "EncryptedSharedPreferences",
            "MAX_RATE_LIMIT_ENTRIES",
        ]
        missing = [k for k in required if k not in t]
        return not missing, f"missing={missing}" if missing else "all 4 SecurityStore invariants present"

    def chk_cloudflared() -> tuple[bool, str]:
        t = read_text(root, tunnel_path)
        has_ha = bool(re.search(r"TARGET_HA_CONNECTIONS\s*=\s*4\b", t))
        has_proto = '"--protocol"' in t and '"http2"' in t
        ok = has_ha and has_proto
        return ok, f"TARGET_HA_CONNECTIONS=4 ({has_ha}), --protocol http2 ({has_proto})"

    def chk_gradle_packaging() -> tuple[bool, str]:
        t = read_text(root, gradle_path)
        has_abi = '"arm64-v8a"' in t
        has_legacy = bool(re.search(r"useLegacyPackaging\s*=\s*true", t))
        has_sec = "security-crypto" in t
        ok = has_abi and has_legacy and has_sec
        return ok, f"arm64-v8a={has_abi}, useLegacyPackaging={has_legacy}, security-crypto={has_sec}"

    def chk_zero_emoji() -> tuple[bool, str]:
        targets = sorted((root / "app/src").rglob("*.kt")) + [root / readme_path]
        hits: list[str] = []
        for f in targets:
            if not f.is_file():
                continue
            txt = f.read_text(encoding="utf-8")
            m = EMOJI_RE.search(txt)
            if m:
                hits.append(f"{f.relative_to(root)} (U+{ord(m.group(0)):04X})")
        return not hits, f"emoji_hits={hits}" if hits else f"0 emojis across {len(targets)} files"

    def chk_readme_bytes() -> tuple[bool, str]:
        p = root / readme_path
        size = p.stat().st_size
        return size <= README_MAX_BYTES, f"README.md={size} B (cap {README_MAX_BYTES} B)"

    def chk_url_parity() -> tuple[bool, str]:
        exact_files = [models_path, service_path, readme_path]
        missing = [f for f in exact_files if EXPECTED_PUBLIC_MCP_URL not in read_text(root, f)]
        srv = read_text(root, server_path)
        if EXPECTED_PUBLIC_MCP_URL not in srv and not (EXPECTED_PUBLIC_BASE in srv and '"/mcp"' in srv):
            missing.append(server_path)
        ui = read_text(root, ui_path)
        ui_has_url = (
            EXPECTED_PUBLIC_MCP_URL in ui
            or "PocketMcpService.PUBLIC_MCP_URL" in ui
            or "snapshot.publicUrl" in ui
        )
        ui_has_other_host = bool(re.search(r"https://(?!mcp\.limuyo\.loc\.cc)[^\s\"']+/mcp", ui))
        if not ui_has_url or ui_has_other_host:
            missing.append(ui_path)
        return not missing, f"missing_or_mismatched={missing}" if missing else "URL parity verified across all 5 files"

    def chk_token_placeholder_parity() -> tuple[bool, str]:
        missing = [
            f
            for f in (readme_path, ui_path)
            if EXPECTED_TOKEN_PLACEHOLDER not in read_text(root, f)
        ]
        return not missing, f"missing={missing}" if missing else "token placeholder parity verified"

    def chk_ui_tool_count() -> tuple[bool, str]:
        t = read_text(root, ui_path)
        has_28 = "28" in t and bool(re.search(r"28\s*项工具", t))
        has_stale_26 = bool(re.search(r"26\s*项工具", t))
        ok = has_28 and not has_stale_26
        return ok, f"has_28_tools={has_28}, stale_26_tools={has_stale_26}"

    def chk_ui_tier_accuracy() -> tuple[bool, str]:
        t = read_text(root, ui_path)
        errors: list[str] = []
        if "无拦截" in t:
            errors.append('MainActivity still contains "无拦截"')
        m = re.search(r"PermissionTier\.FILES_READ_WRITE\s*->\s*Pair\((.*?)\)\s*\n", t, flags=re.DOTALL)
        if m:
            block = m.group(1)
            parts = re.findall(r'"([^"]*)"', block)
            confirm_text = parts[-1] if len(parts) >= 2 else block
            forbidden_in_confirm = [
                "phone_vibrate",
                "phone_notify",
                "phone_clipboard_set",
                "ui_tree",
                "震动与通知",
                "写入剪贴板",
                "无障碍控件树",
            ]
            bad = [tok for tok in forbidden_in_confirm if tok in confirm_text]
            if bad:
                errors.append(f"FILES_READ_WRITE confirmText falsely lists {bad}")
        return not errors, "; ".join(errors) if errors else "FILES_READ_WRITE & FULL_ACCESS UI copy accurate"

    def chk_ci_gate() -> tuple[bool, str]:
        t = read_text(root, ci_path)
        idx_verify = t.find("python3 scripts/verify_contract.py")
        idx_gradle = t.find("testDebugUnitTest")
        ok = idx_verify != -1 and idx_gradle != -1 and idx_verify < idx_gradle
        return ok, f"verify_contract before testDebugUnitTest={ok}"

    def chk_no_unbounded_invoke_all() -> tuple[bool, str]:
        t = read_text(root, tool_exec_path)
        bad: list[str] = []
        total_calls = 0
        for m in re.finditer(r"\bioPool\.invokeAll\s*\(", t):
            total_calls += 1
            line_no = t.count("\n", 0, m.start()) + 1
            paren = extract_brace_block(t, m.start(), "(", ")")
            args = split_top_level_args(paren)
            has_timeout = len(args) >= 3 and "TimeUnit" in args[2]
            if not has_timeout:
                bad.append(f"L{line_no}:{paren}")
        return (
            not bad,
            f"unbounded_invokeAll={bad}"
            if bad
            else f"all {total_calls} ioPool.invokeAll calls bounded with TimeUnit",
        )

    def chk_no_hardcoded_tier_in_resolve_path() -> tuple[bool, str]:
        t = read_text(root, tool_exec_path)
        bad: list[str] = []
        total_calls = 0
        for m in re.finditer(r"(?<!fun\s)\bresolvePath\s*\(", t):
            prefix = t[max(0, m.start() - 16) : m.start()]
            if re.search(r"\bfun\s+$", prefix):
                continue
            total_calls += 1
            line_no = t.count("\n", 0, m.start()) + 1
            paren = extract_brace_block(t, m.start(), "(", ")")
            if re.search(r"\bPermissionTier\s*\.", paren):
                bad.append(f"L{line_no}:{paren}")
        return (
            not bad,
            f"hardcoded_tier_calls={bad}"
            if bad
            else f"all {total_calls} resolvePath calls forward caller tier",
        )

    def chk_no_unsafe_json_array_to_string() -> tuple[bool, str]:
        t = read_text(root, tool_exec_path)
        lines = t.splitlines()
        bad: list[str] = []
        arr_vars: set[str] = set(re.findall(r"\b(?:val|var)\s+(\w+)\s*=[^\n]*\boptJSONArray\s*\(", t))
        arr_vars |= set(re.findall(r"\b(\w+)\s*:\s*JSONArray\b", t))
        for m in re.finditer(r"when\s*\(\s*val\s+(\w+)\s*=[^)]+\)\s*\{", t):
            block = extract_brace_block(t, m.start(), "{", "}")
            if "is JSONArray" in block:
                arr_vars.add(m.group(1))
        for idx, line in enumerate(lines, start=1):
            for m in re.finditer(r"\b(\w+)\.opt\s*\([^)]*\)\s*\??\.toString\s*\(", line):
                var_name = m.group(1)
                window = "\n".join(lines[max(0, idx - 3) : idx])
                has_null_guard = bool(re.search(rf"\b{re.escape(var_name)}\.isNull\s*\(", window))
                if var_name in arr_vars or not has_null_guard:
                    bad.append(f"L{idx}:{line.strip()}")
            for var_name in arr_vars:
                m_bind = re.search(
                    rf"\bval\s+(\w+)\s*=\s*{re.escape(var_name)}\.opt\s*\(",
                    line,
                )
                if m_bind:
                    elem = m_bind.group(1)
                    lookahead = "\n".join(lines[idx - 1 : min(len(lines), idx + 4)])
                    if (
                        re.search(rf"\b{re.escape(elem)}\s*\??\.toString\s*\(", lookahead)
                        and not re.search(rf"\b{re.escape(var_name)}\.isNull\s*\(", lookahead)
                        and not re.search(rf"\bis\s+String\b", lookahead)
                    ):
                        bad.append(f"L{idx}:{line.strip()}")
        return (
            not bad,
            f"unsafe_json_array_to_string={bad}"
            if bad
            else "no unsafe JSONArray opt().toString() calls in ToolExecutor.kt",
        )

    add("version_gradle", chk_version_gradle)
    add("version_server", chk_version_server)
    add("tool_count_known", chk_known_tools)
    add("tool_three_way_parity", chk_tool_three_way_parity)
    add("high_impact_tools", chk_high_impact_tools)
    add("ui_action_long_click", chk_ui_action_long_click)
    add("mcp_head_handler", chk_mcp_head_handler)
    add("mcp_protocol_version", chk_mcp_protocol_version)
    add("mcp_www_authenticate", chk_mcp_www_authenticate)
    add("mcp_well_known_5", chk_mcp_well_known_routes)
    add("mcp_streaming_and_tcp", chk_mcp_streaming_and_tcp)
    add("mcp_csp_and_cors", chk_mcp_csp_and_cors)
    add("security_store_invariants", chk_security_store)
    add("cloudflared_invariants", chk_cloudflared)
    add("gradle_packaging_invariants", chk_gradle_packaging)
    add("zero_emoji", chk_zero_emoji)
    add("readme_byte_cap", chk_readme_bytes)
    add("url_parity", chk_url_parity)
    add("token_placeholder_parity", chk_token_placeholder_parity)
    add("ui_tool_count_28", chk_ui_tool_count)
    add("ui_tier_accuracy", chk_ui_tier_accuracy)
    add("ci_workflow_gate", chk_ci_gate)
    add("no_unbounded_invoke_all", chk_no_unbounded_invoke_all)
    add("no_hardcoded_tier_in_resolve_path", chk_no_hardcoded_tier_in_resolve_path)
    add("no_unsafe_json_array_to_string", chk_no_unsafe_json_array_to_string)

    results: list[dict[str, str]] = []
    for check_id, fn in checks:
        try:
            ok, msg = fn()
        except Exception as exc:
            ok, msg = False, f"exception: {exc}"
        results.append({"id": check_id, "status": "PASS" if ok else "FAIL", "message": msg})
    return results


def main() -> int:
    default_root = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(description="Verify PocketMCP v2.1.0 contract invariants.")
    parser.add_argument("--root", type=Path, default=default_root, help="Repository root directory")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit machine-readable JSON")
    args = parser.parse_args()

    results = run_checks(args.root.resolve())
    passed = sum(1 for r in results if r["status"] == "PASS")
    total = len(results)
    all_ok = passed == total

    if args.as_json:
        payload = {
            "ok": all_ok,
            "passed": passed,
            "total": total,
            "checks": results,
        }
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        for r in results:
            print(f"[{r['status']}] {r['id']}: {r['message']}")
        print(f"PASSED {passed}/{total}")

    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())

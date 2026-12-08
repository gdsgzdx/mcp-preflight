#!/usr/bin/env python3
"""mcp-preflight: Zero-dependency pre-flight security & health checker for MCP configs."""

from __future__ import annotations

import argparse
import ctypes
import json
import os
import re
import shutil
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from urllib.parse import parse_qsl, urlparse

CONFIG_NAMES = {".mcp.json", "mcp.json", "claude_desktop_config.json"}
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".next"}
NPM_RUNNERS = {"npx", "npx.cmd", "pnpx", "pnpx.cmd", "bunx", "bunx.exe"}
PKG_FLAG_NEXT = {"-p", "--package", "--from"}
SECRET_KEY_RE = re.compile(
    r"(?:^|_|-)(?:token|secret|api[-_]?key|apikey|password|passwd|private[-_]?key|credential|auth(?:orization)?)$",
    re.I,
)
SECRET_PREFIX_RE = re.compile(
    r"^(?:gh[pous]_[A-Za-z0-9_]{12,}|github_pat_[A-Za-z0-9_]{16,}|sk-(?:ant-|proj-)?[A-Za-z0-9_-]{16,}|"
    r"(?:sk|rk)_live_[A-Za-z0-9]{12,}|xox[bpa]-[A-Za-z0-9-]{12,}|AIza[0-9A-Za-z_-]{20,}|"
    r"(?:AKIA|ASIA)[0-9A-Z]{16}|hf_[A-Za-z0-9]{16,}|fc-[A-Za-z0-9]{16,}|lin_api_[A-Za-z0-9]{16,}|"
    r"figd_[A-Za-z0-9_-]{16,}|npm_[A-Za-z0-9]{16,}|glpat-[A-Za-z0-9_-]{16,})$"
)
ENV_REF_RE = re.compile(r"\$\{(?:env:)?([A-Za-z_][A-Za-z0-9_]*)(?::-(.*?))?\}")
PLACEHOLDER_RE = re.compile(
    r"^(?:\$\{.*\}|\$[A-Za-z_][A-Za-z0-9_]*|<[^>]+>|your[-_].*|replace[-_].*|change[-_]?me|example[-_]?.*|dummy|xxx+|test[-_]?token)$",
    re.I,
)
RISKY_FLAGS = {
    "--autoconnect": "attaches to your personal Chrome session & all open tabs; prefer --isolated or --headless",
    "--auto-connect": "attaches to your personal Chrome session & all open tabs; prefer --isolated or --headless",
    "--dangerously-skip-permissions": "disables permission prompts for the MCP server",
    "--allow-all": "grants unrestricted permissions; scope access explicitly",
    "--no-sandbox": "disables OS process sandboxing",
    "--yolo": "bypasses safety confirmations",
}
LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1", "0.0.0.0"}


@dataclass
class Finding:
    file: str
    server: str
    rule: str
    severity: str  # "ERROR" | "WARN"
    message: str
    fix: str


def strip_jsonc(text: str) -> str:
    """Remove // and /* */ comments and trailing commas outside string literals."""
    out: list[str] = []
    i, n, in_str = 0, len(text), False
    while i < n:
        ch = text[i]
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
        elif ch == '"':
            in_str = True
            out.append(ch)
            i += 1
        elif ch == "/" and i + 1 < n and text[i + 1] == "/":
            i = text.find("\n", i + 2)
            i = n if i == -1 else i
        elif ch == "/" and i + 1 < n and text[i + 1] == "*":
            end = text.find("*/", i + 2)
            i = n if end == -1 else end + 2
        else:
            out.append(ch)
            i += 1
    cleaned = "".join(out)
    res, in_str, i, n = [], False, 0, len(cleaned)
    while i < n:
        ch = cleaned[i]
        if in_str:
            res.append(ch)
            if ch == "\\" and i + 1 < n:
                res.append(cleaned[i + 1])
                i += 2
                continue
            if ch == '"':
                in_str = False
        elif ch == '"':
            in_str = True
            res.append(ch)
        elif ch == ",":
            j = i + 1
            while j < n and cleaned[j] in " \t\r\n":
                j += 1
            if j < n and cleaned[j] in "}]":
                i += 1
                continue
            res.append(ch)
        else:
            res.append(ch)
        i += 1
    return "".join(res)


def redact(val: str) -> str:
    s = val.strip()
    return "***" if len(s) <= 8 else f"{s[:6]}...{s[-4:]}"


def is_placeholder(val: str) -> bool:
    s = val.strip()
    return not s or bool(PLACEHOLDER_RE.match(s)) or "${" in s


def looks_like_secret(key: str | None, val: str) -> bool:
    s = val.strip()
    if is_placeholder(s):
        return False
    if SECRET_PREFIX_RE.match(s):
        return True
    if s.lower().startswith(("bearer ", "basic ")):
        tok = s.split(None, 1)[1].strip() if " " in s else ""
        return bool(tok) and not is_placeholder(tok) and len(tok) >= 8
    return bool(key and SECRET_KEY_RE.search(key) and len(s) >= 8)


def load_env_file(path: Path) -> set[str]:
    keys: set[str] = set()
    for raw in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k = line.split("=", 1)[0].strip()
        k = k[7:].strip() if k.startswith("export ") else k
        if k:
            keys.add(k)
    return keys


def discover_configs(targets: list[Path]) -> list[Path]:
    found, seen = [], set()
    for target in targets:
        if target.is_file():
            rp = target.resolve()
            if rp not in seen:
                seen.add(rp)
                found.append(target)
        elif target.is_dir():
            for root, dirs, files in os.walk(target):
                dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
                for fname in sorted(files):
                    if fname in CONFIG_NAMES:
                        p = Path(root) / fname
                        if p.resolve() not in seen:
                            seen.add(p.resolve())
                            found.append(p)
    return found


def is_pinned_pkg(runner: str, spec: str) -> bool:
    if spec.startswith(("./", "../", "/", "\\", "http://", "https://", "git+", "file:")):
        return True
    if runner == "uvx":
        return any(op in spec for op in ("==", ">=", "<=", "~=", "@"))
    rest = spec.split("/", 1)[1] if spec.startswith("@") and "/" in spec else spec
    if "@" not in rest:
        return False
    ver = rest.rsplit("@", 1)[1].lower()
    return bool(ver) and ver not in {"latest", "next", "canary", "beta", "alpha"}


def extract_runner_pkg(args: list[str]) -> str | None:
    i = 0
    while i < len(args):
        a = args[i]
        if a in PKG_FLAG_NEXT and i + 1 < len(args):
            return args[i + 1]
        if a.startswith(("--package=", "--from=")):
            return a.split("=", 1)[1]
        if not a.startswith("-"):
            return a
        i += 1
    return None


def audit_config(path: Path, cwd: Path, available_env: set[str], check_cmd: bool) -> tuple[list[Finding], int]:
    rp, rcwd = path.resolve(), cwd.resolve()
    rel = rp.relative_to(rcwd).as_posix() if rp.is_relative_to(rcwd) else path.as_posix()
    data = json.loads(strip_jsonc(path.read_text(encoding="utf-8")))
    if not isinstance(data, dict):
        raise ValueError("top-level JSON must be an object")
    servers = data.get("mcpServers") or data.get("servers") or {}
    if not isinstance(servers, dict):
        raise ValueError("mcpServers/servers must be an object")

    top_ignore = set(data.get("_preflightIgnore") or [])
    findings: list[Finding] = []

    def check_envs(text: str, name: str, loc: str, out: list[Finding]) -> None:
        for m in ENV_REF_RE.finditer(text):
            var, default_val = m.group(1), m.group(2)
            if not default_val and var not in available_env:
                out.append(Finding(
                    rel, name, "UNSET_ENV_VAR", "ERROR",
                    f"{loc} references ${{{var}}} (not set in environment)",
                    f"export {var}=... or pass --env-file .env",
                ))

    for name, cfg in servers.items():
        if not isinstance(cfg, dict):
            continue
        ignored = top_ignore | set(cfg.get("_preflightIgnore") or [])
        sf: list[Finding] = []

        for sec in ("env", "headers"):
            mapping = cfg.get(sec)
            if isinstance(mapping, dict):
                for k, v in mapping.items():
                    if not isinstance(v, str):
                        continue
                    check_envs(v, name, f"{sec}.{k}", sf)
                    if looks_like_secret(k, v):
                        hint = re.sub(r"[^A-Za-z0-9_]", "_", k).upper()
                        sf.append(Finding(
                            rel, name, "SECRET_LITERAL", "ERROR",
                            f"hardcoded secret in {sec}.{k} ({redact(v)})",
                            f'replace with "${{{hint}}}" and set it via environment',
                        ))

        for ukey in ("url", "serverUrl"):
            u = cfg.get(ukey)
            if not isinstance(u, str) or not u.strip():
                continue
            check_envs(u, name, ukey, sf)
            parsed = urlparse(u)
            if parsed.password and not is_placeholder(parsed.password):
                sf.append(Finding(
                    rel, name, "SECRET_LITERAL", "ERROR",
                    f"hardcoded credential in {ukey} ({parsed.scheme}://{parsed.username}:***@{parsed.hostname})",
                    f"move credentials out of {ukey} into an environment variable",
                ))
            for qk, qv in parse_qsl(parsed.query):
                if looks_like_secret(qk, qv):
                    sf.append(Finding(
                        rel, name, "SECRET_LITERAL", "ERROR",
                        f"hardcoded secret in {ukey} query param '{qk}' ({redact(qv)})",
                        f'pass "{qk}" via header or ${{{qk.upper()}}} instead of literal URL',
                    ))
            if parsed.scheme == "http" and (parsed.hostname or "").lower() not in LOCAL_HOSTS:
                sf.append(Finding(
                    rel, name, "RISKY_FLAG", "WARN",
                    f"unencrypted remote endpoint in {ukey} ({parsed.hostname})",
                    "switch endpoint scheme from http:// to https://",
                ))

        cmd = cfg.get("command")
        args = [str(a) for a in cfg.get("args", [])] if isinstance(cfg.get("args"), list) else []
        if isinstance(cmd, str) and cmd.strip():
            check_envs(cmd, name, "command", sf)
            if check_cmd and "${" not in cmd:
                if "/" in cmd or "\\" in cmd:
                    p = Path(cmd).expanduser()
                    exists = p.exists() if p.is_absolute() else (path.parent / p).exists()
                else:
                    exists = shutil.which(cmd) is not None
                if not exists:
                    sf.append(Finding(
                        rel, name, "MISSING_COMMAND", "ERROR",
                        f"command '{cmd}' not found on PATH",
                        f"install '{cmd}' or update command to a valid executable path",
                    ))
            runner = Path(cmd).name.lower()
            if runner in NPM_RUNNERS or runner in {"uvx", "uvx.exe"}:
                rkey = "uvx" if runner.startswith("uvx") else "npx"
                pkg = extract_runner_pkg(args)
                if pkg and "${" not in pkg and not is_pinned_pkg(rkey, pkg):
                    sep = "==" if rkey == "uvx" else "@"
                    sf.append(Finding(
                        rel, name, "UNPINNED_PACKAGE", "WARN",
                        f"unpinned {rkey} package '{pkg}' (can drift across runs)",
                        f"pin an explicit version, e.g. '{pkg}{sep}<version>'",
                    ))

        for idx, arg in enumerate(args):
            check_envs(arg, name, f"args[{idx}]", sf)
            if arg.lower() in RISKY_FLAGS:
                sf.append(Finding(rel, name, "RISKY_FLAG", "WARN", f"risky flag '{arg}'", RISKY_FLAGS[arg.lower()]))
            if "=" in arg:
                k, v = arg.split("=", 1)
                if looks_like_secret(k.lstrip("-"), v):
                    sf.append(Finding(
                        rel, name, "SECRET_LITERAL", "ERROR",
                        f"hardcoded secret in args[{idx}] ({k}={redact(v)})",
                        "move secret out of CLI args into env with ${VAR}",
                    ))
            elif looks_like_secret(None, arg):
                sf.append(Finding(
                    rel, name, "SECRET_LITERAL", "ERROR",
                    f"hardcoded secret token in args[{idx}] ({redact(arg)})",
                    "move secret out of CLI args into env with ${VAR}",
                ))
            elif idx > 0 and not arg.startswith("-") and looks_like_secret(args[idx - 1].lstrip("-"), arg):
                sf.append(Finding(
                    rel, name, "SECRET_LITERAL", "ERROR",
                    f"hardcoded secret after {args[idx - 1]} ({redact(arg)})",
                    "move secret out of CLI args into env with ${VAR}",
                ))

        findings.extend(f for f in sf if f.rule not in ignored)
    return findings, len(servers)


def use_color(mode: str) -> bool:
    if mode != "auto":
        return mode == "always"
    if os.environ.get("NO_COLOR") is not None or not sys.stdout.isatty():
        return False
    if os.name == "nt":
        try:
            k32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
            h, m = k32.GetStdHandle(-11), ctypes.c_uint()
            if k32.GetConsoleMode(h, ctypes.byref(m)):
                k32.SetConsoleMode(h, m.value | 0x0004)
        except Exception:
            return False
    return True


def fmt(text: str, code: str, color: bool) -> str:
    return f"\x1b[{code}m{text}\x1b[0m" if color else text


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="mcp-preflight", description="Pre-flight security & health checker for MCP configs.")
    p.add_argument("targets", nargs="+", type=Path, help="MCP config files or directories to scan")
    p.add_argument("--json", action="store_true", help="Output findings as JSON")
    p.add_argument("--strict", action="store_true", help="Fail (exit 1) on warnings as well as errors")
    p.add_argument("--env-file", type=Path, help="Optional .env file providing variable names")
    p.add_argument("--no-cmd-check", action="store_true", help="Skip checking if local commands exist on PATH")
    p.add_argument("--color", choices=("auto", "always", "never"), default="auto", help="Colorize output")
    args = p.parse_args(argv)

    missing = [str(t) for t in args.targets if not t.exists()]
    if missing:
        print(f"error: path not found: {', '.join(missing)}", file=sys.stderr)
        return 2
    configs = discover_configs(args.targets)
    if not configs:
        print("error: no MCP config files found (.mcp.json, mcp.json, claude_desktop_config.json)", file=sys.stderr)
        return 2

    available_env = set(os.environ.keys())
    if args.env_file:
        if not args.env_file.is_file():
            print(f"error: env file not found: {args.env_file}", file=sys.stderr)
            return 2
        available_env |= load_env_file(args.env_file)

    all_findings: list[Finding] = []
    total_servers = 0
    for cfg_path in configs:
        try:
            findings, count = audit_config(cfg_path, Path.cwd(), available_env, not args.no_cmd_check)
            all_findings.extend(findings)
            total_servers += count
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            print(f"error: failed to parse {cfg_path}: {exc}", file=sys.stderr)
            return 2

    errors = sum(1 for f in all_findings if f.severity == "ERROR")
    warns = sum(1 for f in all_findings if f.severity == "WARN")
    failed = errors > 0 or (args.strict and warns > 0)

    if args.json:
        print(json.dumps({
            "files_scanned": len(configs),
            "servers_checked": total_servers,
            "errors": errors,
            "warnings": warns,
            "passed": not failed,
            "findings": [asdict(f) for f in all_findings],
        }, indent=2))
    else:
        color = use_color(args.color)
        for f in all_findings:
            badge = fmt("ERROR", "1;31", color) if f.severity == "ERROR" else fmt("WARN ", "1;33", color)
            print(f"{badge} {fmt(f'[{f.rule}]', '35', color)} {fmt(f'{f.file} [{f.server}]', '2', color)}: {f.message}")
            print(f"      {fmt('fix:', '36', color)} {f.fix}")
        if all_findings:
            status = fmt("FAIL", "1;31", color) if failed else fmt("PASS (with warnings)", "1;33", color)
            print(f"\n{status}: {errors} error(s), {warns} warning(s) across {total_servers} server(s) in {len(configs)} file(s).")
        else:
            print(f"{fmt('OK', '1;32', color)}: 0 errors, 0 warnings across {total_servers} server(s) in {len(configs)} file(s).")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())

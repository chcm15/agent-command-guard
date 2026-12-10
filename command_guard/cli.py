"""Command line entry point: hook (stdin JSON), check (one command) and eval (case file)."""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import TextIO

from .audit import append_entry
from .engine import Decision, Guard
from .evaluation import load_cases, run_cases
from .policy import PolicyError, load_policy

EXIT_CODES = {"allow": 0, "deny": 2, "ask": 3}
DEFAULT_AUDIT_LOG = "command-guard-audit.jsonl"


def _posix(path: str) -> str:
    return path.replace("\\", "/")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="command_guard", description="Avalia comandos de shell e SQL antes da execução.")
    parser.add_argument("--policy", help="arquivo TOML da política (padrão: a embutida)")
    parser.add_argument("--project-root", help="pasta do projeto (padrão: pasta atual)")
    parser.add_argument("--home", help="pasta pessoal usada para ~ e $HOME")
    parser.add_argument("--mode", choices=["enforce", "audit"], help="sobrepõe o modo da política")
    parser.add_argument("--log", help="arquivo JSON Lines de registro")
    sub = parser.add_subparsers(dest="cmd")
    sub.add_parser("hook", help="lê JSON da entrada padrão (padrão)")
    check = sub.add_parser("check", help="avalia um comando passado como argumento")
    check.add_argument("--tool", choices=["shell", "sql"], default="shell")
    check.add_argument("text")
    ev = sub.add_parser("eval", help="mede acertos e falsos positivos num arquivo de casos")
    ev.add_argument("cases")
    return parser


def main(argv: list[str] | None = None, stdin: TextIO | None = None,
         stdout: TextIO | None = None) -> int:
    stdin = stdin or sys.stdin
    stdout = stdout or sys.stdout
    ns = build_parser().parse_args(argv)
    try:
        policy = load_policy(ns.policy)
    except PolicyError as exc:
        # Fail closed: a broken policy must not let commands through.
        print(json.dumps({"decision": "deny", "reason": str(exc), "rules": []},
                         ensure_ascii=False), file=stdout)
        return EXIT_CODES["deny"]

    root = _posix(ns.project_root or os.getcwd())
    home = _posix(ns.home or os.path.expanduser("~"))

    if ns.cmd == "eval":
        data, cases = load_cases(ns.cases)
        guard = Guard(policy, data.get("project_root", root), data.get("home", home))
        report = run_cases(guard, cases)
        print("\n".join(report.lines()), file=stdout)
        return 0 if not report.mismatches else 1

    guard = Guard(policy, root, home)
    payload: dict = {}
    if ns.cmd == "check":
        payload = {"tool": ns.tool, "command": ns.text}
        decision = guard.evaluate(ns.tool, ns.text)
    else:
        try:
            payload = json.loads(stdin.read() or "null")
            if not isinstance(payload, dict) or not isinstance(payload.get("command"), str):
                raise ValueError("esperado objeto com 'tool' e 'command'")
            decision = guard.evaluate(payload.get("tool", ""), payload["command"],
                                      payload.get("cwd"))
        except ValueError as exc:  # JSONDecodeError is a ValueError
            decision = Decision("deny", f"entrada inválida: {exc}", ("invalid-input",))
            payload = payload if isinstance(payload, dict) else {}

    mode = ns.mode or policy.mode
    final = decision if mode == "enforce" else Decision("allow", decision.reason, decision.rules)
    out = {**final.to_dict(), "mode": mode}
    if mode == "audit":
        out["would_be"] = decision.action

    log_path = ns.log or policy.log_file or (DEFAULT_AUDIT_LOG if mode == "audit" else "")
    if log_path:
        append_entry(log_path, {"tool": payload.get("tool"), "command": payload.get("command"),
                                **out})
    print(json.dumps(out, ensure_ascii=False), file=stdout)
    return EXIT_CODES[final.action]

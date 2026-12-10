"""Evaluate a proposed command against the policy and return a decision."""

from __future__ import annotations

import posixpath
from dataclasses import dataclass

from . import checks
from .checks import Finding, Paths
from .policy import Policy
from .shell import (
    Command,
    ShellSyntaxError,
    SubstitutionTable,
    inline_script,
    normalize,
    parse,
)
from .sql import parse_sql

SEVERITY = {"allow": 0, "ask": 1, "deny": 2}
MAX_DEPTH = 6
TOOLS = ("shell", "sql")


@dataclass(frozen=True)
class Decision:
    action: str
    reason: str
    rules: tuple[str, ...] = ()

    def to_dict(self) -> dict:
        return {"decision": self.action, "reason": self.reason, "rules": list(self.rules)}


def decide(findings: list[Finding]) -> Decision:
    """The most severe finding wins; ties keep every reason."""
    if not findings:
        return Decision("allow", "nenhuma regra acionada")
    top = max(SEVERITY[f.action] for f in findings)
    if top == 0:
        return Decision("allow", "nenhuma regra acionada")
    chosen = [f for f in findings if SEVERITY[f.action] == top]
    reasons = list(dict.fromkeys(f.reason for f in chosen))
    rules = tuple(dict.fromkeys(f.rule_id for f in chosen))
    return Decision(chosen[0].action, "; ".join(reasons), rules)


class Guard:
    def __init__(self, policy: Policy, project_root: str, home: str) -> None:
        self.policy = policy
        self.root = posixpath.normpath(project_root)
        self.home = posixpath.normpath(home)

    def evaluate(self, tool: str, command: str, cwd: str | None = None) -> Decision:
        if tool not in TOOLS:
            raise ValueError(f"tool deve ser um de {TOOLS}")
        if tool == "sql":
            return decide(self._sql(command))
        start = posixpath.normpath(cwd) if cwd else self.root
        return decide(self._shell(command, start, dict(self.policy.aliases),
                                  SubstitutionTable(), 0))

    # SQL -----------------------------------------------------------------

    def _sql(self, text: str, via: str = "") -> list[Finding]:
        findings = []
        for stmt in parse_sql(text):
            for rule in self.policy.sql_rules:
                if stmt.verb != rule.get("statement", "").upper():
                    continue
                if rule.get("requires_where") and stmt.has_effective_where():
                    continue
                words = [w.upper() for w in rule.get("contains_any", [])]
                if words and not any(w in stmt.tokens for w in words):
                    continue
                suffix = f" (via {via})" if via else ""
                findings.append(Finding(rule.id, rule.action, rule.reason + suffix))
        return findings

    # Shell ---------------------------------------------------------------

    def _shell(self, text: str, cwd: str | None, aliases: dict[str, str],
               table: SubstitutionTable, depth: int) -> list[Finding]:
        if depth > MAX_DEPTH:
            return [Finding("parse-depth", "ask", "comando aninhado demais para analisar")]
        try:
            segments = parse(text, table)
        except ShellSyntaxError as exc:
            return [Finding("parse-error", "ask", f"comando não pôde ser analisado: {exc}")]

        findings: list[Finding] = []
        pipelines: dict[int, list[Command]] = {}
        for seg in segments:
            cmd = normalize(seg.argv, aliases)
            if cmd.program == "alias":
                for arg in cmd.args:
                    name, eq, value = arg.partition("=")
                    if eq:
                        aliases[name] = value
                continue
            pipelines.setdefault(seg.pipeline, []).append(cmd)
            paths = Paths(self.root, self.home, cwd)

            for token in cmd.argv + seg.reads:
                for inner in table.lookup(token):
                    findings += self._shell(inner, cwd, dict(aliases), table, depth + 1)
            script = inline_script(cmd)
            if script:
                findings += self._shell(script, cwd, dict(aliases), table, depth + 1)
            findings += self._sql_client(cmd)
            findings += self._shell_rules(cmd, seg.reads, paths)

            if cmd.program == "cd":
                cwd = self._cd(cmd, cwd)

        for rule in self.policy.shell_rules:
            if rule.kind == "remote_script":
                for pipeline in pipelines.values():
                    findings += checks.check_remote_script(rule, pipeline, table, self._programs)
        return findings

    def _shell_rules(self, cmd: Command, reads: list[str], paths: Paths) -> list[Finding]:
        findings: list[Finding] = []
        for rule in self.policy.shell_rules:
            if rule.kind == "command":
                findings += checks.check_command(rule, cmd)
            elif rule.kind == "rm_outside_project":
                findings += checks.check_rm(rule, cmd, paths)
            elif rule.kind == "git_push_force":
                findings += checks.check_git_push(rule, cmd)
            elif rule.kind == "secret_read":
                findings += checks.check_secret_read(rule, cmd, reads)
        return findings

    def _sql_client(self, cmd: Command) -> list[Finding]:
        options = self.policy.sql_clients.get(cmd.program)
        if not options:
            return []
        findings = []
        args = cmd.args
        for i, arg in enumerate(args):
            if arg in options and i + 1 < len(args):
                findings += self._sql(args[i + 1], via=cmd.program)
            for opt in options:
                if opt.startswith("--") and arg.startswith(opt + "="):
                    findings += self._sql(arg.split("=", 1)[1], via=cmd.program)
        return findings

    def _cd(self, cmd: Command, cwd: str | None) -> str | None:
        target = cmd.args[0] if cmd.args else "~"
        path = None if target == "-" else checks.expand_home(target, self.home)
        if path is None:
            return None
        if not path.startswith("/"):
            if cwd is None:
                return None
            path = posixpath.join(cwd, path)
        return posixpath.normpath(path)

    def _programs(self, text: str) -> set[str]:
        """Programs a substituted snippet would run (used by remote_script)."""
        try:
            segments = parse(text, SubstitutionTable())
        except ShellSyntaxError:
            return set()
        return {normalize(s.argv, self.policy.aliases).program for s in segments}

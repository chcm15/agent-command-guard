"""Shell rule checks. Each check returns zero or more findings for one command."""

from __future__ import annotations

import posixpath
from collections.abc import Callable
from dataclasses import dataclass
from fnmatch import fnmatchcase

from .policy import Rule
from .shell import Command, SubstitutionTable, executes_stdin, parse_args

GIT_GLOBAL_WITH_VALUE = {"-C", "-c", "--git-dir", "--work-tree", "--namespace"}
GLOB_CHARS = "*?["


@dataclass(frozen=True)
class Finding:
    rule_id: str
    action: str
    reason: str


@dataclass(frozen=True)
class Paths:
    """Where the command runs. `cwd` is None when a `cd` made it unknowable."""

    root: str
    home: str
    cwd: str | None


def git_subcommand(args: list[str]) -> tuple[str | None, list[str]]:
    i = 0
    while i < len(args):
        arg = args[i]
        if arg in GIT_GLOBAL_WITH_VALUE:
            i += 2
        elif arg.startswith("-"):
            i += 1
        else:
            return arg, args[i + 1:]
    return None, []


def _subcommand(cmd: Command) -> tuple[str | None, list[str]]:
    if cmd.program == "git":
        return git_subcommand(cmd.args)
    for i, arg in enumerate(cmd.args):
        if not arg.startswith("-"):
            return arg, cmd.args[i + 1:]
    return None, []


def _has_flag(group: str, flags: set[str]) -> bool:
    return any(alt in flags for alt in group.split("|"))


def check_command(rule: Rule, cmd: Command) -> list[Finding]:
    """Generic rule: program, optional subcommand, flags and argument patterns."""
    if not any(fnmatchcase(cmd.program, p) for p in rule.get("program", [])):
        return []
    args = cmd.args
    if rule.get("subcommand"):
        sub, args = _subcommand(cmd)
        if sub != rule.get("subcommand"):
            return []
    flags, positional = parse_args(args)
    if not all(_has_flag(g, flags) for g in rule.get("flags_all", [])):
        return []
    flags_any = rule.get("flags_any", [])
    if flags_any and not any(_has_flag(g, flags) for g in flags_any):
        return []
    args_any = rule.get("args_any", [])
    if args_any and not any(fnmatchcase(p, pat) for p in positional for pat in args_any):
        return []
    return [Finding(rule.id, rule.action, rule.reason)]


def expand_home(arg: str, home: str) -> str | None:
    """Expand ~ and $HOME. Return None if the value depends on anything else."""
    if arg == "~" or arg.startswith("~/"):
        arg = home + arg[1:]
    elif arg.startswith("~"):
        return None  # ~otheruser
    arg = arg.replace("${HOME}", home).replace("$HOME", home)
    if "$" in arg or "__SUBST_" in arg:
        return None
    return arg


def _inside(path: str, root: str) -> bool:
    return root == "/" or path == root or path.startswith(root + "/")


def classify_target(raw: str, paths: Paths, rule: Rule) -> str:
    """Return outside, root, root_glob, protected, inside, allowed or unknown."""
    path = expand_home(raw, paths.home)
    if path is None:
        return "unknown"
    if not path.startswith("/"):
        if paths.cwd is None:
            return "unknown"
        path = posixpath.join(paths.cwd, path)
    full = posixpath.normpath(path)
    if any(fnmatchcase(full, pat) for pat in rule.get("allowed_outside", [])):
        return "allowed"
    parts = full.split("/")
    glob_at = next((i for i, p in enumerate(parts) if any(c in p for c in GLOB_CHARS)), None)
    base = full if glob_at is None else ("/".join(parts[:glob_at]) or "/")
    if not _inside(base, paths.root):
        return "outside"
    if base == paths.root:
        return "root" if glob_at is None else "root_glob"
    first = posixpath.relpath(base, paths.root).split("/")[0]
    return "protected" if first in rule.get("protected_inside", []) else "inside"


def check_rm(rule: Rule, cmd: Command, paths: Paths) -> list[Finding]:
    if cmd.program != "rm":
        return []
    flags, targets = parse_args(cmd.args)
    if not any(f in flags for f in rule.get("recursive_flags", ["-r", "-R", "--recursive"])):
        return []
    unknown = rule.get("unknown_action", "ask")
    inside = rule.get("inside_action", "ask")
    findings = []
    if cmd.unknown_args:
        findings.append(Finding(rule.id, unknown, "rm recursivo com alvos vindos da entrada"))
    for target in targets:
        kind = classify_target(target, paths, rule)
        if kind == "outside":
            findings.append(Finding(rule.id, rule.action, f"{rule.reason}: {target}"))
        elif kind == "root":
            findings.append(Finding(rule.id, rule.action, f"apaga a pasta do projeto: {target}"))
        elif kind == "unknown":
            findings.append(Finding(rule.id, unknown, f"alvo do rm não resolvido: {target}"))
        elif kind in ("root_glob", "protected"):
            findings.append(Finding(rule.id, inside, f"rm recursivo em área sensível: {target}"))
    return findings


def check_git_push(rule: Rule, cmd: Command) -> list[Finding]:
    if cmd.program != "git":
        return []
    sub, args = git_subcommand(cmd.args)
    if sub != "push":
        return []
    flags, positional = parse_args(args)
    force = any(f in flags for f in rule.get("force_flags", ["-f", "--force"]))
    delete = "--delete" in flags or "-d" in flags
    protected = rule.get("branches", ["main", "master"])
    findings = []
    if "--mirror" in flags:
        findings.append(Finding(rule.id, rule.action, "push --mirror reescreve todas as branches"))
    refspecs = positional[1:]
    for spec in refspecs:
        plus = spec.startswith("+")
        spec = spec.lstrip("+")
        src, colon, dst = spec.rpartition(":")
        dst = (dst if colon else spec).removeprefix("refs/heads/")
        removes = delete or (bool(colon) and src == "")
        if dst in protected and (force or plus or removes):
            findings.append(Finding(rule.id, rule.action, f"{rule.reason}: {dst}"))
    if force and not refspecs:
        findings.append(Finding(rule.id, rule.get("unknown_action", "ask"),
                                "push forçado sem branch explícita"))
    return findings


def candidate_paths(arg: str) -> list[str]:
    out = [arg]
    if "=" in arg:
        out.append(arg.split("=", 1)[1])
    if "@" in arg:
        out.append(arg.rsplit("@", 1)[1])
    return out


def check_secret_read(rule: Rule, cmd: Command, reads: list[str]) -> list[Finding]:
    paths = list(reads)
    if cmd.program in rule.get("readers", []):
        paths += [c for arg in cmd.args for c in candidate_paths(arg)]
    findings = []
    for path in paths:
        name = posixpath.basename(path.rstrip("/"))
        if any(fnmatchcase(name, p) for p in rule.get("patterns", [])) and not any(
                fnmatchcase(name, p) for p in rule.get("allowed", [])):
            findings.append(Finding(rule.id, rule.action, f"{rule.reason}: {path}"))
    return findings


def check_remote_script(rule: Rule, pipeline: list[Command], table: SubstitutionTable,
                        programs_in: Callable[[str], set[str]]) -> list[Finding]:
    """Downloader piped into an interpreter, or interpreter fed by a substitution.

    `programs_in(text)` returns the programs a substituted text would run.
    """
    downloaders = set(rule.get("downloaders", ["curl", "wget"]))
    interpreters = set(rule.get("interpreters", ["sh", "bash"]))
    findings = []
    downloaded = False
    for cmd in pipeline:
        if cmd.program in downloaders:
            downloaded = True
        elif downloaded and cmd.program in interpreters and executes_stdin(cmd):
            findings.append(Finding(rule.id, rule.action, f"{rule.reason}: | {cmd.program}"))
        if cmd.program in interpreters | {"eval", "source", "."}:
            for arg in cmd.args:
                if any(programs_in(text) & downloaders for text in table.lookup(arg)):
                    findings.append(Finding(rule.id, rule.action,
                                            f"{rule.reason}: {cmd.program} com download"))
    return findings

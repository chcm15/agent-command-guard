"""Shell parsing: substitutions, tokenization, segments and normalization.

The goal is not to be a full shell parser. It turns a command line into a list
of simple commands (argv lists) that the rules can inspect, while keeping the
pieces that hide other commands: command substitution, process substitution,
backticks, `sh -c` strings, aliases and wrappers such as `sudo` or `xargs`.
"""

from __future__ import annotations

import posixpath
import re
import shlex
from dataclasses import dataclass, field

PIPE_OPS = {"|", "|&"}
CONTROL_OPS = {"&&", "||", ";", "&", ";;", "(", ")"} | PIPE_OPS
REDIRECT_OPS = {">", ">>", "<", "<<", "<<<", ">&", "<&", "&>", "&>>", ">|", "<>"}
READ_REDIRECTS = {"<", "<>"}
# Longest first, used to split runs of punctuation such as ")|" or ";&&".
KNOWN_OPS = sorted(CONTROL_OPS | REDIRECT_OPS, key=len, reverse=True)
PUNCTUATION = set("();<>|&")

KEYWORDS = {"if", "then", "else", "elif", "fi", "do", "done", "while", "until",
            "{", "}", "!", "time"}
SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "fish"}

# Wrappers run the command that follows them. Values: options that take an argument.
WRAPPERS: dict[str, set[str]] = {
    "sudo": {"-u", "-g", "-C", "-h", "-p", "-U", "-r", "-t", "-D"},
    "doas": {"-u", "-C"},
    "env": {"-u", "-C"},
    "command": set(),
    "builtin": set(),
    "exec": {"-a"},
    "nohup": set(),
    "nice": {"-n"},
    "ionice": {"-c", "-n"},
    "timeout": {"-s", "-k"},
    "stdbuf": set(),
    "xargs": {"-n", "-I", "-L", "-P", "-d", "-s", "-a", "-E"},
}

ASSIGNMENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
PLACEHOLDER_RE = re.compile(r"__SUBST_(\d+)__")
MAX_ALIAS_EXPANSIONS = 8


class ShellSyntaxError(ValueError):
    """Raised when a command line cannot be tokenized."""


class SubstitutionTable:
    """Keeps the text of every `$(...)`, backtick and `<(...)` found so far."""

    def __init__(self) -> None:
        self.items: list[str] = []

    def add(self, text: str) -> str:
        self.items.append(text)
        return f"__SUBST_{len(self.items) - 1}__"

    def ids(self, token: str) -> list[int]:
        return [int(m) for m in PLACEHOLDER_RE.findall(token)]

    def lookup(self, token: str) -> list[str]:
        return [self.items[i] for i in self.ids(token)]


@dataclass
class Segment:
    """One simple command inside a command line."""

    argv: list[str]
    pipeline: int
    reads: list[str] = field(default_factory=list)  # files read through "<"


@dataclass
class Command:
    """A segment after aliases and wrappers were resolved."""

    argv: list[str]
    unknown_args: bool = False  # extra arguments arrive at run time (xargs)

    @property
    def program(self) -> str:
        return posixpath.basename(self.argv[0]) if self.argv else ""

    @property
    def args(self) -> list[str]:
        return self.argv[1:]


def extract_substitutions(text: str, table: SubstitutionTable) -> str:
    """Replace substitutions with placeholders and newlines with ';'."""
    out: list[str] = []
    i, n = 0, len(text)
    single = double = False
    while i < n:
        c = text[i]
        if single:
            out.append(c)
            single = c != "'"
            i += 1
            continue
        if c == "\\" and i + 1 < n:
            out.append(text[i:i + 2])
            i += 2
            continue
        if c == "'" and not double:
            single = True
        elif c == '"':
            double = not double
        elif (c == "$" or (c in "<>" and not double)) and text.startswith("(", i + 1):
            end = _matching_paren(text, i + 1)
            out.append(table.add(text[i + 2:end]))
            i = end + 1
            continue
        elif c == "`":
            end = text.find("`", i + 1)
            if end < 0:
                raise ShellSyntaxError("crase sem fechamento")
            out.append(table.add(text[i + 1:end]))
            i = end + 1
            continue
        elif c == "\n" and not double:
            out.append(" ; ")
            i += 1
            continue
        out.append(c)
        i += 1
    if single or double:
        raise ShellSyntaxError("aspas sem fechamento")
    return "".join(out)


def _matching_paren(text: str, open_idx: int) -> int:
    depth = 0
    single = double = False
    i = open_idx
    while i < len(text):
        c = text[i]
        if c == "\\" and not single:
            i += 2
            continue
        if c == "'" and not double:
            single = not single
        elif c == '"' and not single:
            double = not double
        elif not single and not double:
            if c == "(":
                depth += 1
            elif c == ")":
                depth -= 1
                if depth == 0:
                    return i
        i += 1
    raise ShellSyntaxError("parêntese sem fechamento")


def tokenize(text: str) -> list[str]:
    lexer = shlex.shlex(text, posix=True, punctuation_chars=True)
    lexer.whitespace_split = True
    try:
        raw = list(lexer)
    except ValueError as exc:
        raise ShellSyntaxError(str(exc)) from exc
    tokens: list[str] = []
    for tok in raw:
        if tok and set(tok) <= PUNCTUATION and tok not in CONTROL_OPS | REDIRECT_OPS:
            tokens.extend(_split_operators(tok))
        else:
            tokens.append(tok)
    return tokens


def _split_operators(run: str) -> list[str]:
    parts = []
    while run:
        op = next(o for o in KNOWN_OPS if run.startswith(o))
        parts.append(op)
        run = run[len(op):]
    return parts


def split_segments(tokens: list[str]) -> list[Segment]:
    segments: list[Segment] = []
    argv: list[str] = []
    reads: list[str] = []
    pipeline = 0
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok in REDIRECT_OPS:
            target = tokens[i + 1] if i + 1 < len(tokens) else ""
            if tok in READ_REDIRECTS and target:
                reads.append(target)
            i += 2
            continue
        if tok in CONTROL_OPS:
            if argv or reads:
                segments.append(Segment(argv, pipeline, reads))
            argv, reads = [], []
            if tok not in PIPE_OPS | {"(", ")"}:  # a subshell can feed a pipe
                pipeline += 1
            i += 1
            continue
        argv.append(tok)
        i += 1
    if argv or reads:
        segments.append(Segment(argv, pipeline, reads))
    return segments


def parse(text: str, table: SubstitutionTable) -> list[Segment]:
    return split_segments(tokenize(extract_substitutions(text, table)))


def normalize(argv: list[str], aliases: dict[str, str]) -> Command:
    """Drop keywords, assignments and wrappers; expand aliases."""
    argv = list(argv)
    unknown = False
    expanded: set[str] = set()
    for _ in range(MAX_ALIAS_EXPANSIONS + len(WRAPPERS)):
        while argv and (argv[0] in KEYWORDS or ASSIGNMENT_RE.match(argv[0])):
            argv.pop(0)
        if not argv:
            break
        head = argv[0]
        if head in aliases and head not in expanded:
            expanded.add(head)
            argv = shlex.split(aliases[head]) + argv[1:]
            continue
        name = posixpath.basename(head)
        if name in WRAPPERS:
            argv = _strip_wrapper(name, argv[1:])
            unknown = unknown or name == "xargs"
            continue
        break
    return Command(argv, unknown)


def _strip_wrapper(name: str, rest: list[str]) -> list[str]:
    takes_value = WRAPPERS[name]
    i = 0
    while i < len(rest):
        arg = rest[i]
        if arg == "--":
            i += 1
            break
        if name == "env" and ASSIGNMENT_RE.match(arg):
            i += 1
            continue
        if arg.startswith("-") and len(arg) > 1:
            i += 2 if arg in takes_value else 1
            continue
        break
    rest = rest[i:]
    if name == "timeout" and rest:
        rest = rest[1:]  # the duration
    return rest


def parse_args(args: list[str]) -> tuple[set[str], list[str]]:
    """Split arguments into flags and positionals. `-rf` becomes {-r, -f}."""
    flags: set[str] = set()
    positional: list[str] = []
    end_of_flags = False
    for arg in args:
        if end_of_flags or arg == "-" or not arg.startswith("-"):
            positional.append(arg)
        elif arg == "--":
            end_of_flags = True
        elif arg.startswith("--"):
            flags.add(arg.split("=", 1)[0])
        elif arg[1:].isdigit():
            positional.append(arg)
        else:
            flags.update(f"-{ch}" for ch in arg[1:])
    return flags, positional


def inline_script(cmd: Command) -> str | None:
    """Return the script given to `sh -c '...'` or `eval ...`, if any."""
    if cmd.program == "eval":
        return " ".join(cmd.args)
    if cmd.program not in SHELLS:
        return None
    args = cmd.args
    for i, arg in enumerate(args):
        if arg.startswith("-") and not arg.startswith("--") and "c" in arg[1:]:
            rest = [a for a in args[i + 1:] if not a.startswith("-")]
            return rest[0] if rest else None
    return None


def executes_stdin(cmd: Command) -> bool:
    """True when an interpreter would run whatever arrives on standard input."""
    flags, positional = parse_args(cmd.args)
    if cmd.program in SHELLS and "-s" in flags:
        return True
    return not positional or positional[0] == "-"

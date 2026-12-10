"""SQL parsing: comments and literals removed, statements split, verbs found."""

from __future__ import annotations

import re
from dataclasses import dataclass

TOKEN_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_$]*|\d+(?:\.\d+)?|''|<>|!=|<=|>=|\S")
DML_VERBS = {"SELECT", "INSERT", "UPDATE", "DELETE", "MERGE"}
TAUTOLOGIES = (["1", "=", "1"], ["TRUE"], ["''", "=", "''"], ["1"])


@dataclass(frozen=True)
class Statement:
    tokens: tuple[str, ...]
    verb: str
    verb_index: int

    def where_clause(self) -> list[str] | None:
        """Tokens of the top-level WHERE clause, or None when there is none."""
        depth = 0
        clause: list[str] | None = None
        for tok in self.tokens[self.verb_index + 1:]:
            if tok == "(":
                depth += 1
            elif tok == ")":
                depth -= 1
            if clause is not None:
                if depth == 0 and tok in {"RETURNING", "ORDER", "LIMIT"}:
                    break
                clause.append(tok)
            elif depth == 0 and tok == "WHERE":
                clause = []
        return clause

    def has_effective_where(self) -> bool:
        clause = self.where_clause()
        return bool(clause) and list(clause) not in [list(t) for t in TAUTOLOGIES]


def strip_sql(text: str) -> str:
    """Remove comments, blank out string literals, neutralize quoted identifiers."""
    out: list[str] = []
    i, n = 0, len(text)
    while i < n:
        if text.startswith("--", i):
            j = text.find("\n", i)
            i = n if j < 0 else j
            out.append(" ")
            continue
        if text.startswith("/*", i):
            j = text.find("*/", i + 2)
            i = n if j < 0 else j + 2
            out.append(" ")
            continue
        c = text[i]
        if c in "'\"`":
            j = i + 1
            while j < n:
                if text[j] == c:
                    if j + 1 < n and text[j + 1] == c:  # doubled quote escape
                        j += 2
                        continue
                    break
                j += 1
            out.append(" '' " if c == "'" else " ident ")
            i = j + 1
            continue
        out.append(c)
        i += 1
    return "".join(out)


def parse_sql(text: str) -> list[Statement]:
    tokens = [t.upper() for t in TOKEN_RE.findall(strip_sql(text))]
    statements: list[Statement] = []
    current: list[str] = []
    for tok in tokens + [";"]:
        if tok == ";":
            if current:
                verb, index = _main_verb(current)
                statements.append(Statement(tuple(current), verb, index))
            current = []
        else:
            current.append(tok)
    return statements


def _main_verb(tokens: list[str]) -> tuple[str, int]:
    if tokens[0] != "WITH":
        return tokens[0], 0
    depth = 0
    for i, tok in enumerate(tokens):
        if tok == "(":
            depth += 1
        elif tok == ")":
            depth -= 1
        elif depth == 0 and tok in DML_VERBS:
            return tok, i
    return "WITH", 0

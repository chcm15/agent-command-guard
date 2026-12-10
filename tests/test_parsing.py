from command_guard.shell import SubstitutionTable, normalize, parse, parse_args
from command_guard.sql import parse_sql


def test_short_flags_are_expanded():
    flags, positional = parse_args(["-rf", "--force", "--", "-x"])
    assert flags == {"-r", "-f", "--force"}
    assert positional == ["-x"]


def test_operator_runs_are_split_and_pipelines_tracked():
    segments = parse("(echo a)|sh; ls", SubstitutionTable())  # subshell feeds the pipe
    assert [s.argv for s in segments] == [["echo", "a"], ["sh"], ["ls"]]
    assert segments[0].pipeline == segments[1].pipeline != segments[2].pipeline


def test_substitution_becomes_placeholder():
    table = SubstitutionTable()
    segments = parse('echo "$(whoami)" `date`', table)
    assert table.items == ["whoami", "date"]
    assert all("__SUBST_" in a for a in segments[0].argv[1:])


def test_wrappers_and_assignments_are_removed():
    cmd = normalize(["LANG=C", "sudo", "-u", "root", "env", "X=1", "nice", "-n", "5", "rm"], {})
    assert cmd.argv == ["rm"]


def test_sql_comments_and_strings_are_ignored():
    [stmt] = parse_sql("select '--; drop' /* drop */ from t -- drop")
    assert stmt.verb == "SELECT"
    assert "DROP" not in stmt.tokens


def test_sql_where_inside_subquery_does_not_count():
    [stmt] = parse_sql("DELETE FROM t USING (SELECT id FROM u WHERE x = 1) s")
    assert not stmt.has_effective_where()

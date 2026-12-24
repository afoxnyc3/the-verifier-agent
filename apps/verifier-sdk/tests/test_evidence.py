"""Step 6: every quote must match the file at the reviewed commit."""

from verifier_agent.evidence import EvidenceChecker, blob_at, locate

TEXT = "def a():\n    x = compute( 1,\n                 2 )\n    return x\n\ndef b():\n    return 1\n"


def test_locate_single_line_and_whitespace():
    assert locate("return x", TEXT) == [4]
    assert locate("x = compute( 1,", TEXT) == [2]
    assert locate("x   =  compute(1,", TEXT) == []  # whitespace runs are folded, not removed
    assert locate("    return   x  ", TEXT) == [4]
    assert locate("return", TEXT) == [4, 7]
    assert locate("no such code", TEXT) == []
    assert locate("   \n  ", TEXT) == []


def test_locate_multi_line_must_be_contiguous():
    assert locate("x = compute( 1,\n2 )\nreturn x", TEXT) == [2]
    assert locate("compute( 1,\n 2 )", TEXT) == [2]
    assert locate("def a():\n    return x", TEXT) == []  # skips lines 2-3
    assert locate("return x\n\ndef b():", TEXT) == [4]


def test_checker_accepts_a_real_quote(repo):
    root, sha = repo
    checker = EvidenceChecker(root, sha, {"app.py"})
    good = checker.check("app.py", 6, "query = f\"SELECT * FROM users WHERE name = '{name}'\"")
    assert good.ok and good.found_line == 6
    assert checker.check("./app.py", 8, "return conn.execute(query).fetchall()").ok  # within tolerance of 7


def test_checker_rejects_bad_evidence(repo):
    root, sha = repo
    checker = EvidenceChecker(root, sha, {"app.py"})
    assert "never opened" in checker.check("test_app.py", 2, "assert 1 + 1 == 2").reason
    assert "does not appear" in checker.check("app.py", 6, "query = sanitize(name)  # safe").reason
    assert "not line 1" in checker.check("app.py", 1, "return conn.execute(query).fetchall()").reason
    assert "too short" in checker.check("app.py", 6, "  )  ").reason
    assert "bad path" in checker.check("../app.py", 6, "import sqlite3").reason
    assert "bad path" in checker.check("/etc/passwd", 1, "root:x:0:0:root").reason
    assert not EvidenceChecker(root, sha, {"gone.py"}).check("gone.py", 1, "import sqlite3").ok


def test_quotes_are_checked_against_the_commit_not_the_working_tree(repo):
    root, sha = repo
    (root / "app.py").write_text("def find_user(conn, name):\n    return safe_lookup(conn, name)\n")
    checker = EvidenceChecker(root, sha, {"app.py"})
    assert not checker.check("app.py", 2, "return safe_lookup(conn, name)").ok
    assert checker.check("app.py", 7, "return conn.execute(query).fetchall()").ok
    assert blob_at(root, sha, "app.py").startswith("import os")
    assert blob_at(root, "0" * 40, "app.py") is None

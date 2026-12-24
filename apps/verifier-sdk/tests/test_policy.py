import pytest

from verifier_agent.policy import check_bash, parse_allow_cmds

ALLOWED = [
    "cat README.md",
    "git status",
    "git diff HEAD~1 -- src/app.py",
    "git log -p -n 3",
    "grep -rn 'def main' src | wc -l",
    "ls -la && git status",
    "find . -name '*.py' -type f",
    "jq '.scripts' package.json",
    "echo 'a;b|c'",
    "head -n 20 file.txt; tail -n 5 file.txt",
]

DENIED = [
    "",
    "rm -rf build",
    "echo hi > out.txt",
    "cat a >> b",
    "cat < /etc/passwd",
    "cat $(which python)",
    "cat `which python`",
    "echo ${HOME}",
    "ls\nrm x",
    "ls & rm x",
    "(rm x)",
    "FOO=1 ls",
    "/bin/rm x",
    "./script.sh",
    "git commit -m x",
    "git push",
    "git checkout main",
    "git -c core.pager=sh log",
    "git diff --output=patch.txt",
    "git grep -O foo",
    "find . -delete",
    "find . -exec rm {} +",
    "sort -o out.txt in.txt",
    "sort --output=out.txt in.txt",
    "ls | xargs rm",
    "ls | tee out.txt",
    "ls && npm install",
    "sed -i s/a/b/ f",
    "python -c 'print(1)'",
    "pytest",
    "curl https://example.com",
    "cat 'unterminated",
]


@pytest.mark.parametrize("command", ALLOWED)
def test_allows_read_only(command):
    decision = check_bash(command)
    assert decision.allowed, decision.reason


@pytest.mark.parametrize("command", DENIED)
def test_denies_everything_else(command):
    assert not check_bash(command).allowed


def test_operator_allowlist_is_a_token_prefix():
    extra = parse_allow_cmds(["pytest", "npm test"])
    assert check_bash("pytest -q tests/", extra).allowed
    assert check_bash("npm test", extra).allowed
    assert not check_bash("npm install", extra).allowed
    assert not check_bash("pytest-evil", extra).allowed
    # An allowlisted command does not unlock the rest of a chain.
    assert not check_bash("pytest && rm -rf .", extra).allowed
    assert not check_bash("pytest > out.txt", extra).allowed

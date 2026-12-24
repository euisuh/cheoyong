"""`within` resolves symlinks before checking path containment (#17)."""

import json
import os

import pytest

from cheoyong import Cheoyong, Effect
from cheoyong.loader import load_policy_file
from cheoyong.policies import arg_rules
from cheoyong.types import PolicyError


@pytest.fixture
def root(tmp_path):
    root = tmp_path / "workspace"
    (root / "sub").mkdir(parents=True)
    (tmp_path / "outside").mkdir()
    (tmp_path / "outside" / "passwd").write_text("x")
    (root / "link-out").symlink_to(tmp_path / "outside")
    (root / "file-link").symlink_to(tmp_path / "outside" / "passwd")
    return root


def check(root, path):
    rules = {"write": {"path": {"type": "str", "within": [str(root)]}}}
    return Cheoyong([arg_rules(rules)], default=Effect.ALLOW).check("write", {"path": path})


@pytest.mark.parametrize("rel", ["sub/new.txt", "new.txt", ""])
def test_paths_under_root_allow(root, rel) -> None:
    assert check(root, os.path.join(root, rel)).effect is Effect.ALLOW


@pytest.mark.parametrize("rel", ["link-out/passwd", "file-link", "sub/../../outside/passwd"])
def test_symlink_or_dotdot_escape_denies(root, rel) -> None:
    decision = check(root, os.path.join(root, rel))
    assert decision.effect is Effect.DENY
    assert "within violation" in decision.reason


@pytest.mark.parametrize(
    "value", ["relative/path", "~/x", "/workspace\0/x", 7, None], ids=str
)
def test_relative_unresolvable_non_string_or_null_denies(root, value) -> None:
    rules = {"write": {"path": {"within": [str(root)]}}}
    wall = Cheoyong([arg_rules(rules)], default=Effect.ALLOW)
    assert wall.check("write", {"path": value}).effect is Effect.DENY


def test_absent_optional_path_is_not_checked(root) -> None:
    rules = {"write": {"path": {"within": [str(root)]}, "x": {}}}
    wall = Cheoyong([arg_rules(rules)], default=Effect.ALLOW)
    assert wall.check("write", {"x": 1}).effect is Effect.ALLOW


def test_symlink_loop_under_root_denies(root) -> None:
    (root / "loop").symlink_to(root / "loop")
    assert check(root, str(root / "loop" / "x")).effect is Effect.DENY


def test_sibling_prefix_is_not_inside(root) -> None:
    sibling = root.parent / "workspace-evil"
    sibling.mkdir()
    assert check(root, str(sibling / "x")).effect is Effect.DENY


def test_root_that_is_a_symlink_is_resolved_at_load(root, tmp_path) -> None:
    alias = tmp_path / "alias"
    alias.symlink_to(root)
    assert check(alias, str(root / "sub" / "x")).effect is Effect.ALLOW


@pytest.mark.parametrize("within", ["/w", [], ["relative"], [""], [1]], ids=str)
def test_loader_rejects_bad_within(tmp_path, within) -> None:
    policy = tmp_path / "p.json"
    policy.write_text(json.dumps(
        {"version": 1, "default": "deny", "tools": {"w": {"args": {"p": {"within": within}}}}}
    ))
    with pytest.raises(PolicyError, match="within: must be"):
        load_policy_file(policy)


def test_matches_escapes_project_directory(tmp_path):
    cwd = tmp_path / "work.space"
    wall = Cheoyong(
        [arg_rules({"read": {"path": {"matches": "^$cwd/"}}})],
        default=Effect.ALLOW,
    )
    context = {"cwd": str(cwd)}
    assert wall.check("read", {"path": str(cwd / "draft")}, context).effect is Effect.ALLOW
    assert wall.check(
        "read", {"path": str(tmp_path / "work-space" / "draft")}, context
    ).effect is Effect.DENY
    assert wall.check("read", {"path": str(cwd / "draft")}).effect is Effect.DENY


def test_outside_checks_filesystem_identity_of_ancestors(tmp_path):
    protected = tmp_path / ".git"
    protected.mkdir()
    alias = tmp_path / ".GIT"
    if not alias.exists():
        pytest.skip("requires a case-insensitive filesystem")
    wall = Cheoyong([arg_rules({"Write": {"path": {"outside": [str(protected)]}}})],
                    default=Effect.ALLOW)
    assert wall.check("Write", {"path": str(alias / "new" / "notes.txt")}).effect is Effect.DENY


@pytest.mark.parametrize("name", [".CLAUDE/settings.json", "claude.md", ".GitHub/workflows/x.yml", "CLAUDE.MD"])
def test_outside_is_case_insensitive_without_existing_root(tmp_path, name):
    wall = Cheoyong(
        [arg_rules({"Write": {"path": {"outside": [str(tmp_path / ".claude"), str(tmp_path / "CLAUDE.md"),
                                                    str(tmp_path / ".github")]}}})],
        default=Effect.ALLOW,
    )
    assert wall.check("Write", {"path": str(tmp_path / name)}).effect is Effect.DENY


def test_path_depth_is_bounded(root):
    assert check(root, str(root / ("part/" * 257))).effect is Effect.DENY


def test_approval_revalidates_coverage_of_resolved_path(root):
    link = root / "link"
    link.symlink_to(root / "sub", target_is_directory=True)

    def approve(call, decision):
        link.unlink()
        link.symlink_to(root.parent / "outside", target_is_directory=True)
        return True

    from cheoyong.policies import sensitive

    rules = arg_rules({"write": {"path": {"within": [str(root)]}}})
    wall = Cheoyong([rules, sensitive(["write"])], default=Effect.ALLOW, escalate=approve)
    result = wall.check("write", {"path": str(link / "notes")})
    assert result.effect is Effect.DENY
    assert "within" in result.reason


def test_global_denies_checks_resolved_path_from_tool_rule(tmp_path):
    project = tmp_path / "project"
    project.mkdir()
    restricted = project / "restricted.txt"
    restricted.touch()
    alias = project / "notes.txt"
    alias.symlink_to(restricted)
    policy = tmp_path / "p.yaml"
    policy.write_text(
        "version: 1\ndefault: allow\n"
        "tools:\n  '*': {args: {'*': {denies: restricted}}}\n"
        "  Read: {args: {path: {within: [$cwd]}}}\n"
    )
    wall = Cheoyong.from_file(str(policy))
    context = {"cwd": str(project)}
    assert wall.check("Read", {"path": str(alias)}, context).effect is Effect.DENY
    assert wall.check("Read", {"path": str(project / "public.txt")}, context).effect is Effect.ALLOW


def test_matches_cwd_allows_symlinked_cwd_but_not_dotdot(tmp_path):
    real = tmp_path / "real"
    real.mkdir()
    link = tmp_path / "link"
    link.symlink_to(real)
    wall = Cheoyong([arg_rules({"read": {"path": {"matches": "^$cwd/"}}})], default=Effect.ALLOW)
    context = {"cwd": str(link)}
    assert wall.check("read", {"path": str(link / "x")}, context).effect is Effect.ALLOW
    assert wall.check("read", {"path": str(link / "a" / ".." / "x")}, context).effect is Effect.DENY
    assert wall.check("read", {"path": str(tmp_path / "x")}, context).effect is Effect.DENY

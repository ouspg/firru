"""The collectors write where only root can read, and refuse a directory that
another user could have prepared.

loot-host.sh used to default to /tmp/loot-<hostname> and `mkdir -p` it. A local
user who created that directory first owned what root then wrote into it: the
command lines and rules to read, the files to swap before they were fetched,
and symlinks for root's writes to follow out of the directory. These run the
real scripts as the test user, so ownership by another user is not covered;
the rest is.
"""
import os
import re
import stat
import subprocess
import sys
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="Linux collectors")

SCRIPTS = Path(__file__).resolve().parent.parent / "scripts"


def loot(*args, env=None):
    return subprocess.run(["bash", str(SCRIPTS / "loot-host.sh"), *map(str, args)],
                          capture_output=True, text=True, timeout=120,
                          env={**os.environ, **(env or {})})


def private_outdir(d):
    """conn-audit.sh's check, on its own: its export needs a running audit."""
    src = (SCRIPTS / "conn-audit.sh").read_text()
    fn = re.search(r"^_private_outdir\(\) \{.*?^\}\n", src, re.S | re.M).group(0)
    return subprocess.run(["bash", "-c", f"umask 077\n{fn}\n_private_outdir \"$1\"", "_", str(d)],
                          capture_output=True, text=True, timeout=30)


def mode(p):
    return stat.S_IMODE(p.stat().st_mode)


def test_a_new_directory_and_its_files_are_private(tmp_path):
    out = tmp_path / "loot"
    r = loot(out)
    assert r.returncode == 0, r.stderr
    assert mode(out) == 0o700
    files = [p for p in out.iterdir() if p.is_file()]
    assert any(p.name == "ss" for p in files)
    assert all(mode(p) & 0o077 == 0 for p in files), {p.name: oct(mode(p)) for p in files}


def test_the_default_is_a_fresh_directory_each_run(tmp_path):
    env = {"TMPDIR": str(tmp_path)}
    assert loot(env=env).returncode == 0
    assert loot(env=env).returncode == 0
    dirs = sorted(tmp_path.glob("loot-*"))
    assert len(dirs) == 2
    assert all(mode(d) == 0o700 for d in dirs)


def test_a_planted_symlink_is_not_followed(tmp_path):
    out = tmp_path / "loot"
    out.mkdir(mode=0o700)
    victim = tmp_path / "victim"
    victim.write_text("keep\n")
    (out / "ss").symlink_to(victim)
    r = loot(out)
    assert r.returncode != 0 and "not empty" in r.stderr
    assert victim.read_text() == "keep\n"


def test_an_earlier_run_is_not_mixed_in(tmp_path):
    out = tmp_path / "loot"
    out.mkdir(mode=0o700)
    (out / "netns7-ss").write_text("stale\n")
    r = loot(out)
    assert r.returncode != 0 and "not empty" in r.stderr
    assert sorted(p.name for p in out.iterdir()) == ["netns7-ss"]


def test_an_empty_private_directory_is_used(tmp_path):
    out = tmp_path / "loot"
    out.mkdir(mode=0o700)
    assert loot(out).returncode == 0
    assert (out / "ss").exists()


@pytest.mark.parametrize("setup, reason", [
    (lambda d: d.mkdir(mode=0o777) or d.chmod(0o777), "others can write to it"),
    (lambda d: d.symlink_to(d.parent), "it is a symlink"),
    (lambda d: d.write_text(""), "not a directory"),
])
def test_a_directory_someone_else_could_have_prepared_is_refused(tmp_path, setup, reason):
    out = tmp_path / "loot"
    setup(out)
    for run in (loot, private_outdir):
        r = run(out)
        assert r.returncode != 0 and reason in r.stderr, (run.__name__, r.stderr)


def test_a_parent_others_can_write_to_is_refused_unless_sticky(tmp_path):
    parent = tmp_path / "shared"
    parent.mkdir()
    parent.chmod(0o777)
    for run in (loot, private_outdir):
        r = run(parent / "loot")
        assert r.returncode != 0 and "parent" in r.stderr, (run.__name__, r.stderr)
    assert not (parent / "loot").exists()
    parent.chmod(0o1777)  # like /tmp: others cannot rename what is ours
    assert loot(parent / "loot").returncode == 0
    assert private_outdir(parent / "export").returncode == 0


def test_conn_audit_reuses_its_own_export_directory(tmp_path):
    out = tmp_path / "export"
    assert private_outdir(out).returncode == 0
    assert mode(out) == 0o700
    (out / "conn-audit.jsonl").write_text("{}\n")
    assert private_outdir(out).returncode == 0

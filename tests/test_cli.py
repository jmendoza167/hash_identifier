"""Smoke tests for the hashident command-line interface."""

import subprocess
import sys

import pytest

from hashident import __version__
from hashident.cli import main


def test_version_prints_package_version_and_exits_zero(capsys):
    # argparse's "version" action prints and then raises SystemExit(0).
    with pytest.raises(SystemExit) as exc_info:
        main(["--version"])

    assert exc_info.value.code == 0
    out = capsys.readouterr().out
    assert out.strip() == f"hashident {__version__}"


def test_md5_hash_lists_md5_then_ntlm_and_returns_zero(capsys):
    assert main(["8743b52063cd84097a65d1633f5c74f5"]) == 0

    out = capsys.readouterr().out
    assert "Possible Hashes:\n[+] MD5\n[+] NTLM\n" in out


def test_verbose_md5_hash_prints_ranked_table_and_returns_zero(capsys):
    assert main(["-v", "8743b52063cd84097a65d1633f5c74f5"]) == 0

    out = capsys.readouterr().out
    rows = [line.split()[:2] for line in out.splitlines()]
    assert ["1", "MD5"] in rows
    assert ["2", "NTLM"] in rows
    assert "hashcat -m 0 -a 0 hash.txt wordlist.txt" in out


def test_bcrypt_hash_prints_high_candidate(capsys):
    assert main(["-v", "$2a$05$LhayLxezLhK1LhWvKxCyLOj0j1u.Kj0jZ0pEmm134uzrQlFvQJLF6"]) == 0

    out = capsys.readouterr().out
    assert "1  bcrypt  HIGH" in out
    assert "hashcat -m 3200 -a 0 hash.txt wordlist.txt" in out


def test_mysql_hash_prints_asterisk_note(capsys):
    assert main(["-v", "*FCF7C1B8749CF99D88E5F34271D636178FB5D130"]) == 0

    out = " ".join(capsys.readouterr().out.split())
    assert "save the hash without the leading '*'" in out


def test_garbage_prints_no_match_and_returns_one(capsys):
    assert main(["hello world"]) == 1

    assert "No known hash format matched this input." in capsys.readouterr().out


def test_help_explains_quoting_hashes_with_dollar_signs(capsys):
    with pytest.raises(SystemExit) as exc_info:
        main(["--help"])

    assert exc_info.value.code == 0
    out = capsys.readouterr().out
    assert "single quotes" in out
    assert "PowerShell and bash" in out
    assert "hashident '$2a$05$" in out
    assert all(len(line) <= 80 for line in out.splitlines())


def test_a_closed_output_pipe_ends_quietly(tmp_path):
    hashes = tmp_path / "hashes.txt"
    hashes.write_text("8743b52063cd84097a65d1633f5c74f5\n" * 2000, encoding="utf-8")
    command = [sys.executable, "-m", "hashident.cli", "-f", str(hashes)]
    with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as process:
        process.stdout.readline()
        process.stdout.close()
        assert process.stderr.read() == b""
    assert process.returncode == 141


def test_ctrl_c_during_a_batch_ends_quietly(capsys, monkeypatch):
    def interrupted(*args, **kwargs):
        raise KeyboardInterrupt

    monkeypatch.setattr("hashident.cli.identify", interrupted)

    assert main(["8743b52063cd84097a65d1633f5c74f5"]) == 130
    assert capsys.readouterr().err == ""


def test_options_may_come_between_hashes(capsys):
    assert main([MD5_HASH, "--show-modes", BCRYPT_HASH]) == 0

    out = capsys.readouterr().out
    assert "== arg 1 =" in out
    assert "(hashcat 3200 | john bcrypt)" in out


def test_everything_after_a_double_dash_is_a_hash(capsys):
    assert main([MD5_HASH, "--", "-v"]) == 3
    assert "HASH: -v" in capsys.readouterr().out


# --- Step 9: --from -----------------------------------------------------------

from hashident.models import Context  # noqa: E402
from hashident.signatures import SIGNATURES  # noqa: E402

MD5_HASH = "8743b52063cd84097a65d1633f5c74f5"
BCRYPT_HASH = "$2a$05$LhayLxezLhK1LhWvKxCyLOj0j1u.Kj0jZ0pEmm134uzrQlFvQJLF6"


def test_from_windows_ranks_ntlm_first_and_shows_context(capsys):
    assert main(["-v", "--from", "windows", MD5_HASH]) == 0

    lines = capsys.readouterr().out.splitlines()
    assert "Context: windows" in lines[:4]
    rows = [line.split() for line in lines]
    assert ["1", "NTLM", "MEDIUM", "1000", "nt"] in rows
    assert ["2", "MD5", "MEDIUM", "0", "raw-md5"] in rows


def test_from_is_case_insensitive(capsys):
    assert main(["-v", "--from", "Windows", MD5_HASH]) == 0
    assert "Context: windows" in capsys.readouterr().out


def test_from_windows_lists_ntlm_first_in_the_default_view(capsys):
    assert main(["--from", "windows", MD5_HASH]) == 0
    assert "Possible Hashes:\n[+] NTLM\n[+] MD5\n" in capsys.readouterr().out


def test_md5_without_from_suggests_windows(capsys):
    main(["-v", MD5_HASH])

    out = capsys.readouterr().out
    assert "Re-run with --from windows (NTLM ranks first)" in out
    assert out.count("Tip:") == 1


def test_tip_disappears_when_from_is_given(capsys):
    for context in Context:
        main(["-v", "--from", context.value, MD5_HASH])
        assert "Tip:" not in capsys.readouterr().out, context


def test_bcrypt_shows_no_tips(capsys):
    main(["-v", BCRYPT_HASH])
    assert "Tip:" not in capsys.readouterr().out


def test_invalid_from_exits_2_and_lists_valid_options(capsys):
    with pytest.raises(SystemExit) as exc_info:
        main(["--from", "mac", MD5_HASH])

    assert exc_info.value.code == 2
    err = capsys.readouterr().err
    assert "invalid choice: 'mac'" in err
    for context in Context:
        assert context.value in err
    assert all(len(line) <= 80 for line in err.splitlines())


@pytest.mark.parametrize("sig", SIGNATURES, ids=lambda s: s.name)
@pytest.mark.parametrize("context", [None, *(c.value for c in Context)])
@pytest.mark.parametrize("view", [[], ["--show-modes"], ["-v"], ["-vv"], ["--table"]], ids=str)
def test_cli_output_fits_80_columns_and_is_ascii(capsys, sig, context, view):
    argv = [sig.example] if context is None else ["--from", context, sig.example]
    main([*view, *argv])

    out = capsys.readouterr().out
    assert out.isascii()
    for line in out.splitlines():
        assert len(line) <= 80, line

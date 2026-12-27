import argparse
import json

from roadtools.roadlib.auth import Authentication


def save_tokens(auth, tokenfile, tokens, tokens_stdout=False):
    auth.outfile = str(tokenfile)
    auth.tokendata = tokens
    auth.save_tokens(argparse.Namespace(tokens_stdout=tokens_stdout))


def test_save_tokens_records_previous_tokens(tmp_path):
    tokenfile = tmp_path / ".roadtools_auth"
    historyfile = tmp_path / ".roadtools_history"
    auth = Authentication()

    first = {"refreshToken": "first", "accessToken": "one"}
    second = {"refreshToken": "second", "accessToken": "two"}
    third = {"refreshToken": "third", "accessToken": "three"}

    save_tokens(auth, tokenfile, first)
    assert not historyfile.exists()

    save_tokens(auth, tokenfile, second)
    assert json.loads(tokenfile.read_text()) == second
    assert historyfile.read_text().splitlines() == [
        json.dumps(first, separators=(",", ":"))
    ]

    save_tokens(auth, tokenfile, third)
    assert json.loads(tokenfile.read_text()) == third
    assert historyfile.read_text().splitlines() == [
        json.dumps(first, separators=(",", ":")),
        json.dumps(second, separators=(",", ":")),
    ]

    save_tokens(auth, tokenfile, third)
    assert historyfile.read_text().splitlines() == [
        json.dumps(first, separators=(",", ":")),
        json.dumps(second, separators=(",", ":")),
    ]


def test_save_tokens_history_stays_next_to_custom_tokenfile(tmp_path):
    tokenfile = tmp_path / "tokens.json"
    historyfile = tmp_path / ".roadtools_history"
    auth = Authentication()

    save_tokens(auth, tokenfile, {"refreshToken": "first"})
    save_tokens(auth, tokenfile, {"refreshToken": "second"})

    assert historyfile.read_text().splitlines() == ['{"refreshToken":"first"}']


def test_save_tokens_stdout_does_not_record_history(tmp_path):
    tokenfile = tmp_path / ".roadtools_auth"
    historyfile = tmp_path / ".roadtools_history"
    auth = Authentication()

    save_tokens(auth, tokenfile, {"refreshToken": "first"})
    save_tokens(auth, tokenfile, {"refreshToken": "second"}, tokens_stdout=True)

    assert json.loads(tokenfile.read_text()) == {"refreshToken": "first"}
    assert not historyfile.exists()


def test_save_tokens_skips_history_for_invalid_existing_tokenfile(tmp_path):
    tokenfile = tmp_path / ".roadtools_auth"
    historyfile = tmp_path / ".roadtools_history"
    tokenfile.write_text("not-json")
    auth = Authentication()

    save_tokens(auth, tokenfile, {"refreshToken": "new"})

    assert json.loads(tokenfile.read_text()) == {"refreshToken": "new"}
    assert not historyfile.exists()

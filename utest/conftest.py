from __future__ import annotations

import json
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest
from nacl import pwhash

from CryptoLibrary.utils import CryptoUtility

PASSWORD = 'Sup3r$ecret-test-p4ssword'
CANCEL: dict[str, str] = {}
"""Scripted answer for Ctrl+C: questionary returns an empty dict then."""


@pytest.fixture(autouse=True)
def fast_kdf(monkeypatch: pytest.MonkeyPatch) -> None:
    """Use the cheapest argon2 parameters so that the tests stay fast.

    ``CryptoUtility`` reads its defaults from ``nacl.pwhash.argon2id`` at construction time
    and stores them in the key store, so this does not change the code path under test.
    """
    monkeypatch.setattr(pwhash.argon2id, 'OPSLIMIT_MODERATE', pwhash.argon2i.OPSLIMIT_MIN)
    monkeypatch.setattr(pwhash.argon2id, 'MEMLIMIT_MODERATE', pwhash.argon2i.MEMLIMIT_MIN)


@pytest.fixture
def cancel() -> dict[str, str]:
    return CANCEL


@pytest.fixture
def password() -> str:
    return PASSWORD


@pytest.fixture
def key_path(tmp_path: Path) -> str:
    path = tmp_path / 'keys'
    path.mkdir()
    return str(path)


@pytest.fixture
def make_crypto(key_path: str) -> Callable[..., CryptoUtility]:
    def _make(password: str | None = None) -> CryptoUtility:
        return CryptoUtility(key_path=key_path, password=password)

    return _make


@pytest.fixture
def key_store(make_crypto: Callable[..., CryptoUtility]) -> CryptoUtility:
    """A key pair exported to ``key_path`` and secured with ``PASSWORD`` (password not saved)."""
    crypto = make_crypto(PASSWORD)
    crypto.generate_key_pair()
    crypto.export_private_key_to_file()
    crypto.export_public_key_to_file()
    return crypto


@pytest.fixture
def key_store_with_saved_password(key_store: CryptoUtility) -> CryptoUtility:
    key_store.export_password_hash_to_file()
    return key_store


@pytest.fixture
def private_key_json(key_store: CryptoUtility) -> str:
    with open(key_store.private_key_store, encoding='utf-8') as file:
        return json.dumps(json.load(file))


class ScriptedPrompt:
    """Replacement for ``questionary.prompt`` that answers from a script.

    Each call consumes one answer dict. Only the questions that would be asked are answered:
    ``when`` conditions are evaluated against the answers given so far, and ``filter``
    functions are applied like questionary does it.
    """

    def __init__(self, answers: list[dict[str, str]]) -> None:
        self.answers = list(answers)
        self.asked: list[list[str]] = []

    def __call__(self, questions: list[dict], **_kwargs) -> dict[str, str]:
        if not self.answers:
            raise AssertionError(f'Unexpected prompt: {[q["message"] for q in questions]}')
        scripted = self.answers.pop(0)
        result: dict[str, str] = {}
        if scripted is CANCEL:
            self.asked.append([q['name'] for q in questions])
            return result
        self.asked.append([q['name'] for q in questions])
        for question in questions:
            when = question.get('when')
            if when is not None and not when(result):
                continue
            value = scripted[question['name']]
            choices = question.get('choices')
            assert choices is None or value in choices, f'{value!r} is not one of {choices}'
            if 'filter' in question:
                value = question['filter'](value)
            result[question['name']] = value
        unanswered = set(scripted) - set(result)
        assert not unanswered, f'Scripted answers for questions that were not asked: {unanswered}'
        return result

    def assert_done(self) -> None:
        assert not self.answers, f'Unused scripted answers: {self.answers}'


@pytest.fixture
def scripted_prompt() -> Iterator[Callable[[list[dict[str, str]]], ScriptedPrompt]]:
    created: list[ScriptedPrompt] = []

    def _make(answers: list[dict[str, str]]) -> ScriptedPrompt:
        prompt = ScriptedPrompt(answers)
        created.append(prompt)
        return prompt

    yield _make
    for prompt in created:
        prompt.assert_done()

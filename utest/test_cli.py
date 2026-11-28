"""Tests for the interactive command line tools ``CryptoLibrary`` and ``CryptoClient``.

The questionary prompts are replaced by a scripted prompt. Every dict in a script answers
one ``prompt()`` call, in the order the menus ask them.
"""

import json
import os
from pathlib import Path

import pytest
from nacl.encoding import Base64Encoder

import CryptoClient
import CryptoClient.__main__ as client_main
import CryptoLibrary.__main__ as library_main
from CryptoLibrary.utils import CryptoUtility

MAIN = 'questions'


def fake_qprint(text, **_kwargs):
    """Like ``questionary.print``, which fails for anything but ``str``."""
    if not isinstance(text, str):
        raise AttributeError(f"{type(text).__name__!r} object has no attribute 'replace'")
    print(text)


def menu(choice):
    return {MAIN: choice}


QUIT = menu('Quit')
BACK = menu('Back')


@pytest.fixture
def library_cli(monkeypatch, scripted_prompt, key_path):
    def _run(answers):
        prompt = scripted_prompt(answers)
        monkeypatch.setattr(library_main, 'qprompt', lambda questions, **kwargs: prompt(questions))
        monkeypatch.setattr(library_main, 'qprint', fake_qprint)
        encrypter = library_main.Encrypter()
        encrypter.key_path = key_path
        encrypter.main()
        return encrypter

    return _run


@pytest.fixture
def client_cli(monkeypatch, scripted_prompt, key_path):
    def _run(answers):
        prompt = scripted_prompt(answers)
        monkeypatch.setattr(client_main, 'prompt', lambda questions, **kwargs: prompt(questions))
        monkeypatch.setattr(client_main, 'qprint', fake_qprint)
        monkeypatch.setattr(client_main, 'CryptoUtility', lambda: CryptoUtility(key_path))
        client_main.Encrypter().main()

    return _run


def cipher_from(output):
    return next(line for line in output.splitlines() if line.startswith('crypt:'))


def files_in(key_path):
    return sorted(os.listdir(key_path))


class TestLibraryCliMainMenu:
    def test_quit(self, library_cli, capsys):
        library_cli([QUIT])
        assert 'Bye Bye...' in capsys.readouterr().out

    def test_encrypt(self, library_cli, key_store, capsys):
        library_cli([menu('Encrypt'), {'password': 'to be hidden'}, QUIT])
        cipher = cipher_from(capsys.readouterr().out)
        assert key_store.decrypt_text(cipher) == 'to be hidden'

    def test_encrypt_without_public_key(self, library_cli, capsys):
        library_cli([menu('Encrypt'), QUIT])
        assert 'No public Key found!' in capsys.readouterr().out

    def test_decrypt_with_saved_password(self, library_cli, key_store_with_saved_password, capsys):
        cipher = key_store_with_saved_password.encrypt_text('plain value')
        library_cli([menu('Decrypt'), {'cipher_text': cipher}, QUIT])
        out = capsys.readouterr().out
        assert 'Your password is:' in out
        assert 'plain value' in out

    def test_decrypt_asks_for_password(self, library_cli, key_store, password, capsys):
        cipher = key_store.encrypt_text('plain value')
        library_cli([menu('Decrypt'), {'cipher_text': cipher}, {'password': password}, QUIT])
        assert 'plain value' in capsys.readouterr().out

    def test_open_config_back(self, library_cli):
        library_cli([menu('Open config'), BACK, QUIT])


class TestLibraryCliKeyPair:
    def open_key_pair(self, choice):
        return [menu('Open config'), menu('Configure key pair'), menu(choice)]

    LEAVE = (BACK, BACK, QUIT)

    def test_generate_key_pair_without_saving_password(
        self, library_cli, key_path, password, capsys
    ):
        library_cli(
            [
                *self.open_key_pair('Generate key pair'),
                {'save_pwd': 'No'},
                {'password1': password, 'password2': password},
                *self.LEAVE,
            ]
        )
        out = capsys.readouterr().out
        assert 'Key pair successfully generated!' in out
        assert 'Public Key: ' in out
        assert files_in(key_path) == ['private_key.json', 'public_key.key']
        crypto = CryptoUtility(key_path)
        crypto.password = password
        assert crypto.import_private_key_from_file() is True

    def test_generate_key_pair_and_save_password(self, library_cli, key_path, password):
        library_cli(
            [
                *self.open_key_pair('Generate key pair'),
                {'save_pwd': 'Yes'},
                {'password1': password, 'password2': password},
                *self.LEAVE,
            ]
        )
        assert files_in(key_path) == ['password_hash.json', 'private_key.json', 'public_key.key']
        assert CryptoUtility(key_path).import_private_key_from_file() is True

    def test_regenerate_replaces_existing_key_pair(self, library_cli, key_store, password):
        library_cli(
            [
                *self.open_key_pair('Generate key pair'),
                {'regenerate': 'Yes', 'save_pwd': 'No'},
                {'password1': password, 'password2': password},
                *self.LEAVE,
            ]
        )
        crypto = CryptoUtility(key_store.key_path)
        crypto.password = password
        crypto.import_private_key_from_file()
        assert bytes(crypto.private_key) != bytes(key_store.private_key)

    def test_replacing_existing_key_pair_declined(self, library_cli, key_store, password):
        library_cli([*self.open_key_pair('Generate key pair'), {'regenerate': 'No'}, *self.LEAVE])
        crypto = CryptoUtility(key_store.key_path, password=password)
        crypto.import_private_key_from_file()
        assert bytes(crypto.private_key) == bytes(key_store.private_key)

    def test_generate_without_key_pair_does_not_ask_to_replace(
        self, library_cli, key_path, password
    ):
        library_cli(
            [
                *self.open_key_pair('Generate key pair'),
                {'save_pwd': 'No'},
                {'password1': password, 'password2': password},
                *self.LEAVE,
            ]
        )
        assert files_in(key_path) == ['private_key.json', 'public_key.key']

    def test_password_must_match_and_not_be_empty(self, library_cli, password, capsys):
        library_cli(
            [
                *self.open_key_pair('Generate key pair'),
                {'save_pwd': 'No'},
                {'password1': password, 'password2': 'different'},
                {'password1': '', 'password2': ''},
                {'password1': password, 'password2': password},
                *self.LEAVE,
            ]
        )
        out = capsys.readouterr().out
        assert 'The entered passwords are not equal.' in out
        assert 'Passwords shall not be empty!' in out

    def test_set_key_path_creates_directory(self, library_cli, tmp_path):
        new_path = str(tmp_path / 'new_store')
        encrypter = library_cli(
            [
                *self.open_key_pair('Set key path'),
                {'key_path': new_path, 'create_dir': 'Yes'},
                *self.LEAVE,
            ]
        )
        assert os.path.isdir(new_path)
        assert encrypter.key_path == new_path

    def test_set_key_path_to_existing_directory(self, library_cli, tmp_path):
        existing = tmp_path / 'existing'
        existing.mkdir()
        encrypter = library_cli(
            [*self.open_key_pair('Set key path'), {'key_path': str(existing)}, *self.LEAVE]
        )
        assert encrypter.key_path == str(existing)

    def test_set_key_path_declined_directory_is_not_used(self, library_cli, key_path, tmp_path):
        declined = tmp_path / 'declined'
        encrypter = library_cli(
            [
                *self.open_key_pair('Set key path'),
                {'key_path': str(declined), 'create_dir': 'No'},
                *self.LEAVE,
            ]
        )
        assert encrypter.key_path == key_path
        assert not declined.exists()

    def test_set_key_path_empty_keeps_path(self, library_cli, key_path):
        encrypter = library_cli(
            [
                *self.open_key_pair('Set key path'),
                {'key_path': '', 'create_dir': 'No'},
                *self.LEAVE,
            ]
        )
        assert encrypter.key_path == key_path

    def test_set_key_pair_from_string(
        self, library_cli, private_key_json, key_store, password, tmp_path, monkeypatch
    ):
        target = str(tmp_path / 'target')
        os.mkdir(target)
        library_cli(
            [
                *self.open_key_pair('Set key path'),
                {'key_path': target},
                menu('Set key pair from string'),
                {'private_key_store': private_key_json, 'password': password},
                {'new_pwd': 'No'},
                {'save_pwd': 'Yes'},
                *self.LEAVE,
            ]
        )
        assert files_in(target) == ['password_hash.json', 'private_key.json', 'public_key.key']
        crypto = CryptoUtility(target)
        crypto.import_private_key_from_file()
        assert bytes(crypto.private_key) == bytes(key_store.private_key)

    def test_set_key_pair_from_string_with_new_password(
        self, library_cli, private_key_json, key_store, password, tmp_path
    ):
        target = str(tmp_path / 'target')
        os.mkdir(target)
        library_cli(
            [
                *self.open_key_pair('Set key path'),
                {'key_path': target},
                menu('Set key pair from string'),
                {'private_key_store': private_key_json, 'password': password},
                {'new_pwd': 'Yes'},
                {'password1': 'new password', 'password2': 'new password'},
                {'save_pwd': 'No'},
                *self.LEAVE,
            ]
        )
        assert files_in(target) == ['private_key.json', 'public_key.key']
        crypto = CryptoUtility(target)
        crypto.password = 'new password'
        assert crypto.import_private_key_from_file() is True

    def test_set_key_pair_from_string_with_wrong_password(
        self, library_cli, private_key_json, tmp_path, capsys
    ):
        target = str(tmp_path / 'target')
        os.mkdir(target)
        library_cli(
            [
                *self.open_key_pair('Set key path'),
                {'key_path': target},
                menu('Set key pair from string'),
                {'private_key_store': private_key_json, 'password': 'wrong password'},
                *self.LEAVE,
            ]
        )
        assert files_in(target) == []
        out = capsys.readouterr().out
        assert 'Key pair successfully generated!' not in out
        assert 'Wrong password' in out

    def test_set_key_pair_from_incomplete_json(self, library_cli, key_path, capsys):
        library_cli(
            [
                *self.open_key_pair('Set key pair from string'),
                {'private_key_store': '{"salt": "AAAA"}', 'password': 'x'},
                *self.LEAVE,
            ]
        )
        assert files_in(key_path) == []
        assert 'Key pair successfully generated!' not in capsys.readouterr().out

    def test_set_key_pair_from_empty_string(self, library_cli, key_path):
        library_cli(
            [
                *self.open_key_pair('Set key pair from string'),
                {'private_key_store': ''},
                *self.LEAVE,
            ]
        )
        assert files_in(key_path) == []

    def test_set_key_pair_from_invalid_json(self, library_cli, key_path, capsys):
        library_cli(
            [
                *self.open_key_pair('Set key pair from string'),
                {'private_key_store': '{not json', 'password': 'x'},
                *self.LEAVE,
            ]
        )
        assert files_in(key_path) == []
        out = capsys.readouterr().out
        assert 'Paste the content of private_key.json or enter its path' in out
        assert 'Expecting property name' in out  # the JSON parser detail

    @pytest.mark.parametrize(
        'as_input',
        [
            str,
            lambda path: f'"{path}"',
            lambda path: f"  '{path}'  ",
            lambda path: str(path.parent),
        ],
        ids=['path', 'double quoted', 'single quoted', 'key path directory'],
    )
    def test_set_key_pair_from_path(self, library_cli, key_store, password, tmp_path, as_input):
        target = tmp_path / 'target'
        target.mkdir()
        library_cli(
            [
                *self.open_key_pair('Set key path'),
                {'key_path': str(target)},
                menu('Set key pair from string'),
                {
                    'private_key_store': as_input(Path(key_store.private_key_store)),
                    'password': password,
                },
                {'new_pwd': 'No'},
                {'save_pwd': 'No'},
                *self.LEAVE,
            ]
        )
        assert files_in(str(target)) == ['private_key.json', 'public_key.key']

    def test_set_key_pair_from_path_in_home(
        self, library_cli, key_store, password, tmp_path, monkeypatch
    ):
        monkeypatch.setenv('HOME', str(Path(key_store.key_path).parent))
        monkeypatch.setenv('USERPROFILE', str(Path(key_store.key_path).parent))
        target = tmp_path / 'target'
        target.mkdir()
        library_cli(
            [
                *self.open_key_pair('Set key path'),
                {'key_path': str(target)},
                menu('Set key pair from string'),
                {'private_key_store': '~/keys/private_key.json', 'password': password},
                {'new_pwd': 'No'},
                {'save_pwd': 'No'},
                *self.LEAVE,
            ]
        )
        assert files_in(str(target)) == ['private_key.json', 'public_key.key']

    @pytest.mark.parametrize(
        'content', [b'not json', b'\xff\xfe latin-1', b'\xef\xbb\xbfnot json with BOM']
    )
    def test_set_key_pair_from_file_that_is_no_key_store(
        self, library_cli, key_path, tmp_path, capsys, content
    ):
        file = tmp_path / 'store.json'
        file.write_bytes(content)
        library_cli(
            [
                *self.open_key_pair('Set key pair from string'),
                {'private_key_store': str(file), 'password': 'x'},
                *self.LEAVE,
            ]
        )
        assert files_in(key_path) == []
        assert f'"{file}" is not a valid private key store' in capsys.readouterr().out

    def test_set_key_pair_from_file_with_bom(self, library_cli, key_store, password, tmp_path):
        file = tmp_path / 'store.json'
        with open(key_store.private_key_store, encoding='utf-8') as source:
            file.write_text('\ufeff' + source.read(), encoding='utf-8')
        target = tmp_path / 'target'
        target.mkdir()
        library_cli(
            [
                *self.open_key_pair('Set key path'),
                {'key_path': str(target)},
                menu('Set key pair from string'),
                {'private_key_store': str(file), 'password': password},
                {'new_pwd': 'No'},
                {'save_pwd': 'No'},
                *self.LEAVE,
            ]
        )
        assert files_in(str(target)) == ['private_key.json', 'public_key.key']

    @pytest.mark.skipif(os.name != 'posix' or os.geteuid() == 0, reason='POSIX permissions')
    def test_set_key_pair_from_unreadable_file(self, library_cli, key_store, tmp_path, capsys):
        file = tmp_path / 'store.json'
        file.write_text('{}', encoding='utf-8')
        file.chmod(0)
        library_cli(
            [
                *self.open_key_pair('Set key pair from string'),
                {'private_key_store': str(file), 'password': 'x'},
                *self.LEAVE,
            ]
        )
        assert 'could not be read' in capsys.readouterr().out

    def test_delete_key_pair(self, library_cli, key_store_with_saved_password, key_path, capsys):
        library_cli([*self.open_key_pair('Delete key pair'), {'delete_keys': 'Yes'}, *self.LEAVE])
        assert files_in(key_path) == []
        assert 'Successfully deleted!' in capsys.readouterr().out

    def test_delete_key_pair_declined(self, library_cli, key_store, key_path):
        library_cli([*self.open_key_pair('Delete key pair'), {'delete_keys': 'No'}, *self.LEAVE])
        assert files_in(key_path) == ['private_key.json', 'public_key.key']

    def test_save_private_key_password(self, library_cli, key_store, key_path, password, capsys):
        library_cli(
            [
                *self.open_key_pair('Save private key password'),
                {'password': password},
                *self.LEAVE,
            ]
        )
        assert 'Saved password successfully!' in capsys.readouterr().out
        assert 'password_hash.json' in files_in(key_path)

    def test_save_wrong_private_key_password(
        self, library_cli, key_store, key_path, password, capsys
    ):
        library_cli(
            [
                *self.open_key_pair('Save private key password'),
                {'password': password + 'wrong'},
                *self.LEAVE,
            ]
        )
        assert 'Wrong Password!' in capsys.readouterr().out
        assert 'password_hash.json' not in files_in(key_path)

    def test_save_password_when_already_saved(
        self, library_cli, key_store_with_saved_password, capsys
    ):
        library_cli([*self.open_key_pair('Save private key password'), *self.LEAVE])
        assert 'Password already saved.' in capsys.readouterr().out

    def test_delete_saved_password(
        self, library_cli, key_store_with_saved_password, key_path, capsys
    ):
        library_cli(
            [*self.open_key_pair('Delete saved password'), {'delete_pwd': 'Yes'}, *self.LEAVE]
        )
        assert 'password_hash.json' not in files_in(key_path)
        assert 'Successfully deleted!' in capsys.readouterr().out

    def test_delete_saved_password_declined(
        self, library_cli, key_store_with_saved_password, key_path
    ):
        library_cli(
            [*self.open_key_pair('Delete saved password'), {'delete_pwd': 'No'}, *self.LEAVE]
        )
        assert 'password_hash.json' in files_in(key_path)


class TestLibraryCliPublicKey:
    def open_public_key(self, choice):
        return [menu('Open config'), menu('Configure public key'), menu(choice)]

    LEAVE = (BACK, BACK, QUIT)

    def test_get_public_key(self, library_cli, key_store, capsys):
        library_cli([*self.open_public_key('Get public key from string'), *self.LEAVE])
        expected = Base64Encoder.encode(bytes(key_store.public_key)).decode()
        assert f'Public Key: {expected}' in capsys.readouterr().out

    def test_set_public_key_from_string(self, library_cli, key_path, capsys):
        other = CryptoUtility(key_path)
        other.generate_key_pair()
        b64 = Base64Encoder.encode(bytes(other.public_key)).decode()
        library_cli(
            [*self.open_public_key('Set public key from string'), {'public_key': b64}, *self.LEAVE]
        )
        assert 'Key successfully stored!' in capsys.readouterr().out
        assert CryptoUtility(key_path).import_public_key_from_file() == b64

    def test_set_invalid_public_key(self, library_cli, key_path, capsys):
        library_cli(
            [
                *self.open_public_key('Set public key from string'),
                {'public_key': 'aW52YWxpZA=='},
                *self.LEAVE,
            ]
        )
        assert files_in(key_path) == []
        assert 'Key successfully stored!' not in capsys.readouterr().out

    def test_delete_public_key(self, library_cli, key_store, key_path, capsys):
        library_cli(
            [*self.open_public_key('Delete public key'), {'delete_public': 'Yes'}, *self.LEAVE]
        )
        assert files_in(key_path) == ['private_key.json']
        assert 'Successfully deleted!' in capsys.readouterr().out


class TestCryptoClient:
    def test_quit(self, client_cli, capsys):
        client_cli([QUIT])
        assert 'Bye Bye...' in capsys.readouterr().out

    def test_encrypt(self, client_cli, key_store, capsys):
        client_cli([menu('Encrypt'), {'password': 'client secret'}, QUIT])
        assert key_store.decrypt_text(cipher_from(capsys.readouterr().out)) == 'client secret'

    def test_encrypt_without_public_key(self, client_cli, capsys):
        client_cli([menu('Encrypt'), QUIT])
        assert 'No public Key found!' in capsys.readouterr().out

    def test_get_public_key(self, client_cli, key_store, capsys):
        client_cli([menu('Open config'), menu('Get public key from string'), QUIT])
        expected = Base64Encoder.encode(bytes(key_store.public_key)).decode()
        assert f'Public Key: {expected}' in capsys.readouterr().out

    def test_set_public_key_from_string(self, client_cli, key_path, capsys):
        other = CryptoUtility(key_path)
        other.generate_key_pair()
        b64 = Base64Encoder.encode(bytes(other.public_key)).decode()
        # Returns to the main menu, a single "Quit" ends the program.
        client_cli(
            [menu('Open config'), menu('Set public key from string'), {'public_key': b64}, QUIT]
        )
        out = capsys.readouterr().out
        assert 'Key successfully stored!' in out
        assert out.count('Bye Bye...') == 1
        assert CryptoUtility(key_path).import_public_key_from_file() == b64

    @pytest.mark.parametrize('invalid', ['aW52YWxpZA==', 'not-base64!'])
    def test_set_invalid_public_key_from_string(self, client_cli, key_path, capsys, invalid):
        client_cli(
            [menu('Open config'), menu('Set public key from string'), {'public_key': invalid}, QUIT]
        )
        out = capsys.readouterr().out
        assert 'Key successfully stored!' not in out
        assert 'Bye Bye...' in out
        assert files_in(key_path) == []

    def test_delete_public_key(self, client_cli, key_store, key_path):
        client_cli([menu('Open config'), menu('Delete public key'), {'delete_public': 'Yes'}, QUIT])
        assert files_in(key_path) == ['private_key.json']

    def test_back(self, client_cli):
        client_cli([menu('Open config'), BACK, QUIT])

    def test_main_entry_point(self, monkeypatch):
        called = []
        monkeypatch.setattr(client_main.Encrypter, 'main', lambda self: called.append(True))
        CryptoClient.main()
        assert called == [True]


def test_private_key_json_fixture_is_valid(private_key_json):
    assert set(json.loads(private_key_json)) == {'private_key', 'salt', 'ops', 'mem'}


class TestCliErrorHandling:
    def test_decrypt_invalid_cipher_text(self, library_cli, key_store_with_saved_password, capsys):
        library_cli([menu('Decrypt'), {'cipher_text': 'crypt:abc'}, QUIT])
        out = capsys.readouterr().out
        assert 'Bye Bye...' in out
        assert 'Your password is:' not in out

    def test_decrypt_with_wrong_password(self, library_cli, key_store, capsys):
        cipher = key_store.encrypt_text('plain value')
        library_cli([menu('Decrypt'), {'cipher_text': cipher}, {'password': 'wrong'}, QUIT])
        out = capsys.readouterr().out
        assert 'Wrong password' in out
        assert 'plain value' not in out
        assert out.count('Decryption failed') == 1, 'private key was decrypted twice'

    def test_decrypt_without_key_pair(self, library_cli, capsys):
        library_cli([menu('Decrypt'), {'cipher_text': 'crypt:abc'}, {'password': 'pw'}, QUIT])
        assert 'does not exist' in capsys.readouterr().out

    def test_save_password_without_key_pair(self, library_cli, capsys):
        library_cli(
            [
                menu('Open config'),
                menu('Configure key pair'),
                menu('Save private key password'),
                {'password': 'pw'},
                BACK,
                BACK,
                QUIT,
            ]
        )
        assert 'does not exist' in capsys.readouterr().out

    def test_ctrl_c_in_main_menu_quits(self, library_cli, cancel, capsys):
        library_cli([cancel])
        assert 'Bye Bye...' in capsys.readouterr().out

    def test_ctrl_c_in_sub_menu_quits(self, library_cli, cancel, capsys):
        library_cli([menu('Open config'), menu('Configure key pair'), cancel])
        assert 'Bye Bye...' in capsys.readouterr().out

    def test_ctrl_c_in_question_quits(self, library_cli, key_store, cancel, capsys):
        library_cli([menu('Encrypt'), cancel])
        assert 'Bye Bye...' in capsys.readouterr().out

    def test_client_ctrl_c_quits(self, client_cli, key_store, cancel, capsys):
        client_cli([menu('Encrypt'), cancel])
        assert 'Bye Bye...' in capsys.readouterr().out

    def test_client_ctrl_c_in_main_menu_quits(self, client_cli, cancel, capsys):
        client_cli([cancel])
        assert 'Bye Bye...' in capsys.readouterr().out

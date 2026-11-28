import json
import os
from pathlib import Path

import pytest
from nacl import exceptions, pwhash
from nacl.encoding import Base64Encoder
from nacl.public import PrivateKey

import CryptoLibrary
from CryptoLibrary.utils import CryptoUtility


class TestKeyPath:
    def test_default_key_path_is_keys_folder_next_to_package(self, monkeypatch):
        created = []

        def fake_mkdir(path, *args, **kwargs):
            created.append(path)

        monkeypatch.setattr(os.path, 'isdir', lambda path: True)
        monkeypatch.setattr(os, 'access', lambda path, mode: True)
        monkeypatch.setattr(os, 'mkdir', fake_mkdir)
        crypto = CryptoUtility()
        package_dir = Path(CryptoLibrary.__file__).parent
        assert Path(crypto.key_path).resolve() == (package_dir / 'keys').resolve()
        assert created == []

    def test_existing_directory_is_used(self, key_path):
        crypto = CryptoUtility(key_path)
        assert crypto.key_path == key_path
        assert crypto.private_key_store == os.path.join(key_path, 'private_key.json')
        assert crypto.public_key_file == os.path.join(key_path, 'public_key.key')
        assert crypto.password_hash_file == os.path.join(key_path, 'password_hash.json')

    def test_missing_directory_is_created(self, tmp_path):
        path = tmp_path / 'new_keys'
        CryptoUtility(str(path))
        assert path.is_dir()

    def test_relative_key_path_is_resolved_against_cwd(self, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)
        CryptoUtility('relative_keys')
        assert (tmp_path / 'relative_keys').is_dir()

    def test_uncreatable_directory_raises_value_error(self, tmp_path):
        blocker = tmp_path / 'file'
        blocker.write_text('not a directory')
        with pytest.raises(ValueError, match='is not a valid directory'):
            CryptoUtility(str(blocker / 'keys'))

    def test_not_writeable_directory_raises_permission_error(self, key_path, monkeypatch):
        monkeypatch.setattr(os, 'access', lambda path, mode: False)
        with pytest.raises(PermissionError, match='is not writeable or not executable'):
            CryptoUtility(key_path)

    def test_key_path_getter_validates_directory_still_exists(self, tmp_path):
        path = tmp_path / 'keys'
        crypto = CryptoUtility(str(path))
        path.rmdir()
        with pytest.raises(ValueError, match='is not a valid directory'):
            _ = crypto.key_path


class TestPassword:
    def test_password_is_stored_as_base64_sha512_hash(self, make_crypto, password):
        crypto = make_crypto(password)
        decoded = Base64Encoder.decode(crypto.password)
        assert len(decoded) == 64
        assert password not in crypto.password

    def test_same_password_gives_same_hash(self, make_crypto, password):
        assert make_crypto(password).password == make_crypto(password).password

    def test_different_password_gives_different_hash(self, make_crypto, password):
        assert make_crypto(password).password != make_crypto(password + '!').password

    @pytest.mark.parametrize('empty', [None, ''])
    def test_empty_password_is_ignored(self, make_crypto, empty):
        crypto = make_crypto(empty)
        assert crypto.password is None

    def test_password_is_loaded_from_saved_hash(self, key_store_with_saved_password, make_crypto):
        assert make_crypto().password == key_store_with_saved_password.password

    def test_export_password_hash_writes_json(self, make_crypto, password):
        crypto = make_crypto(password)
        path = crypto.export_password_hash_to_file()
        with open(path, encoding='utf-8') as file:
            assert json.load(file) == {'password_hash': crypto.password}

    def test_export_password_hash_without_password_raises(self, make_crypto):
        with pytest.raises(ValueError, match='No password hash found'):
            make_crypto().export_password_hash_to_file()

    def test_delete_password_hash_file(self, key_store_with_saved_password):
        crypto = key_store_with_saved_password
        assert crypto.delete_password_hash_file() is True
        assert not os.path.exists(crypto.password_hash_file)
        assert crypto.delete_password_hash_file() is False


class TestKeyPair:
    def test_generate_key_pair(self, make_crypto):
        crypto = make_crypto()
        crypto.generate_key_pair()
        assert isinstance(crypto.private_key, PrivateKey)
        assert crypto.public_key == crypto.private_key.public_key

    def test_export_private_key_store_format(self, key_store):
        with open(key_store.private_key_store, encoding='utf-8') as file:
            store = json.load(file)
        assert set(store) == {'private_key', 'salt', 'ops', 'mem'}
        assert store['ops'] == key_store.ops
        assert store['mem'] == key_store.mem
        raw_key = bytes(key_store.private_key)
        assert raw_key not in Base64Encoder.decode(store['private_key'])

    def test_export_private_key_without_key_raises(self, make_crypto, password):
        with pytest.raises(AttributeError, match='No private key found to export'):
            make_crypto(password).export_private_key_to_file()

    def test_import_private_key_with_correct_password(self, key_store, make_crypto, password):
        crypto = make_crypto(password)
        assert crypto.import_private_key_from_file() is True
        assert bytes(crypto.private_key) == bytes(key_store.private_key)
        assert bytes(crypto.public_key) == bytes(key_store.public_key)

    def test_import_private_key_with_saved_password(
        self, key_store_with_saved_password, make_crypto
    ):
        crypto = make_crypto()
        assert crypto.import_private_key_from_file() is True
        assert bytes(crypto.private_key) == bytes(key_store_with_saved_password.private_key)

    def test_import_private_key_with_wrong_password(self, key_store, make_crypto, password):
        crypto = make_crypto(password + 'wrong')
        assert not crypto.import_private_key_from_file()
        assert crypto.private_key is None

    def test_import_private_key_without_password_raises(self, key_store, make_crypto):
        with pytest.raises(AttributeError, match='No password found'):
            make_crypto().import_private_key_from_file()

    def test_set_private_key_from_json_string(
        self, private_key_json, key_store, tmp_path, password
    ):
        other = CryptoUtility(str(tmp_path / 'other'))
        other.password = password
        assert other.set_private_key(private_key_json) is True
        assert bytes(other.private_key) == bytes(key_store.private_key)

    def test_reexport_with_new_password(self, private_key_json, key_store, tmp_path, password):
        other = CryptoUtility(str(tmp_path / 'other'))
        other.password = password
        other.set_private_key(private_key_json)
        other.password = 'another password'
        other.export_private_key_to_file()
        again = CryptoUtility(str(tmp_path / 'other'))
        again.password = 'another password'
        assert again.import_private_key_from_file() is True
        assert bytes(again.private_key) == bytes(key_store.private_key)

    def test_delete_key_store_removes_all_files(self, key_store_with_saved_password):
        crypto = key_store_with_saved_password
        assert crypto.delete_key_store() is True
        for file in (crypto.private_key_store, crypto.public_key_file, crypto.password_hash_file):
            assert not os.path.exists(file)

    def test_delete_key_store_without_files(self, make_crypto):
        assert make_crypto().delete_key_store() is True


class TestPublicKey:
    def test_export_and_import_public_key(self, key_store, make_crypto):
        b64 = make_crypto().import_public_key_from_file()
        assert Base64Encoder.decode(b64) == bytes(key_store.public_key)

    def test_import_missing_public_key_returns_none(self, make_crypto, capsys):
        assert make_crypto().import_public_key_from_file() is None
        assert 'Opening file' in capsys.readouterr().out

    def test_export_public_key_without_key_raises(self, make_crypto):
        with pytest.raises(ValueError, match='No public key found to export'):
            make_crypto().export_public_key_to_file()

    def test_set_public_key_from_base64(self, key_store, make_crypto):
        b64 = Base64Encoder.encode(bytes(key_store.public_key)).decode()
        crypto = make_crypto()
        crypto.set_public_key(b64)
        assert bytes(crypto.public_key) == bytes(key_store.public_key)

    def test_set_invalid_public_key_raises(self, make_crypto):
        with pytest.raises(exceptions.ValueError):
            make_crypto().set_public_key(Base64Encoder.encode(b'too short').decode())

    def test_delete_public_key_file(self, key_store):
        assert key_store.delete_public_key_file() is True
        assert not os.path.exists(key_store.public_key_file)
        assert key_store.delete_public_key_file() is False


class TestEncryptDecrypt:
    @pytest.mark.parametrize(
        'plain',
        ['secret', '', 'äöü ß € 🔑', 'x' * 10_000, ' leading and trailing ', 'line1\nline2'],
    )
    def test_roundtrip(self, key_store, make_crypto, password, plain):
        cipher = make_crypto().encrypt_text(plain)
        assert cipher.startswith('crypt:')
        assert plain not in cipher[len('crypt:') :] or plain == ''
        assert make_crypto(password).decrypt_text(cipher) == plain

    def test_encryption_is_randomized(self, key_store):
        assert key_store.encrypt_text('same') != key_store.encrypt_text('same')

    def test_decrypt_without_prefix(self, key_store, make_crypto, password):
        cipher = key_store.encrypt_text('secret')
        assert make_crypto(password).decrypt_text(cipher[len('crypt:') :]) == 'secret'

    def test_encrypt_loads_public_key_from_file(self, key_store, make_crypto):
        crypto = make_crypto()
        assert crypto.public_key is None
        assert key_store.decrypt_text(crypto.encrypt_text('secret')) == 'secret'

    def test_encrypt_without_public_key_raises(self, make_crypto):
        with pytest.raises(AttributeError, match='No public key known'):
            make_crypto().encrypt_text('secret')

    def test_decrypt_with_wrong_password_raises(self, key_store, make_crypto, password):
        cipher = key_store.encrypt_text('secret')
        with pytest.raises(AttributeError, match='No private key known'):
            make_crypto(password + 'wrong').decrypt_text(cipher)

    def test_decrypt_with_other_key_raises(self, key_store, tmp_path, password):
        cipher = key_store.encrypt_text('secret')
        other = CryptoUtility(str(tmp_path / 'other'))
        other.password = password
        other.generate_key_pair()
        with pytest.raises(exceptions.CryptoError):
            other.decrypt_text(cipher)

    def test_decrypt_tampered_cipher_raises(self, key_store):
        raw = bytearray(Base64Encoder.decode(key_store.encrypt_text('secret')[len('crypt:') :]))
        raw[-1] ^= 0xFF
        with pytest.raises(exceptions.CryptoError):
            key_store.decrypt_text('crypt:' + Base64Encoder.encode(bytes(raw)).decode())

    def test_cipher_pattern(self):
        assert CryptoUtility.CIPHER_PATTERN == '^crypt:(.*)'


class TestErrorMessages:
    """Errors must name the real cause (#16, #24, #33) and keep the old exception types."""

    def test_wrong_password(self, key_store, make_crypto, password):
        from CryptoLibrary.utils import WrongPasswordError

        cipher = key_store.encrypt_text('secret')
        with pytest.raises(WrongPasswordError, match=r'[Ww]rong password') as error:
            make_crypto(password + 'wrong').decrypt_text(cipher)
        assert isinstance(error.value, AttributeError)
        assert key_store.private_key_store in str(error.value)

    def test_import_with_wrong_password_still_returns_falsy(self, key_store, make_crypto):
        assert not make_crypto('wrong').import_private_key_from_file()

    def test_missing_private_key_file_with_password(self, make_crypto, password, key_path):
        from CryptoLibrary.utils import PrivateKeyNotFoundError

        crypto = make_crypto(password)
        with pytest.raises(PrivateKeyNotFoundError, match='No private key known') as error:
            crypto.decrypt_text('crypt:AAAA')
        assert isinstance(error.value, AttributeError)
        assert crypto.private_key_store in str(error.value)
        assert 'key_path' in str(error.value)

    def test_missing_private_key_in_default_key_path_names_import_argument(
        self, monkeypatch, tmp_path
    ):
        from CryptoLibrary.utils import PrivateKeyNotFoundError, cryptoutility

        default = tmp_path / 'default_keys'
        default.mkdir()
        monkeypatch.setattr(cryptoutility, 'DEFAULT_KEY_PATH', str(default))
        crypto = CryptoUtility()
        with pytest.raises(PrivateKeyNotFoundError) as error:
            crypto.import_private_key_from_file()
        message = str(error.value)
        assert 'default key path' in message
        assert str(default) in message
        assert "'key_path' argument" in message

    def test_missing_private_key_file_without_password(self, make_crypto):
        from CryptoLibrary.utils import PrivateKeyNotFoundError

        with pytest.raises(PrivateKeyNotFoundError):
            make_crypto().decrypt_text('crypt:AAAA')

    @pytest.mark.parametrize('with_password', [True, False])
    def test_missing_private_key_file_import_raises(self, make_crypto, password, with_password):
        # 0.4.2 raised here as well (TypeError or 'No password found!'), now with a clear message.
        from CryptoLibrary.utils import PrivateKeyNotFoundError

        with pytest.raises(PrivateKeyNotFoundError):
            make_crypto(password if with_password else None).import_private_key_from_file()

    @pytest.mark.parametrize(
        'content',
        [
            '{',
            '',
            '[]',
            '{"salt": "AAAA"}',
            'not json',
            '{"private_key": "AAAA", "salt": "AAAA", "ops": "3", "mem": 8192}',
            '{"private_key": "AAAA", "salt": "AAAA", "ops": 0, "mem": 8192}',
            '{"private_key": "AAAA", "salt": "AAAA", "ops": 3, "mem": 1099511627776}',
            '{"private_key": "AAAA", "salt": "short", "ops": 3, "mem": 8192}',
            '{"private_key": "!!", "salt": "AAAAAAAAAAAAAAAAAAAAAA==", "ops": 3, "mem": 8192}',
            '{"private_key": "AAAA", "salt": "AAAAAAAAAAAAAAAAAAAAAA==", "ops": 3, "mem": 8192}',
        ],
    )
    def test_corrupt_private_key_file(self, key_store, make_crypto, password, content):
        from CryptoLibrary.utils import InvalidPrivateKeyFileError

        cipher = key_store.encrypt_text('secret')
        with open(key_store.private_key_store, 'w', encoding='utf-8') as file:
            file.write(content)
        with pytest.raises(InvalidPrivateKeyFileError) as error:
            make_crypto(password).decrypt_text(cipher)
        assert isinstance(error.value, AttributeError)
        assert key_store.private_key_store in str(error.value)

    def test_corrupt_private_key_file_import_raises(self, key_store, make_crypto, password):
        # 0.4.2 raised IndexError here, now with a clear message.
        from CryptoLibrary.utils import InvalidPrivateKeyFileError

        with open(key_store.private_key_store, 'w', encoding='utf-8') as file:
            file.write('{')
        with pytest.raises(InvalidPrivateKeyFileError):
            make_crypto(password).import_private_key_from_file()

    def test_set_invalid_private_key_store_is_not_reported_as_wrong_password(
        self, make_crypto, password
    ):
        from CryptoLibrary.utils import InvalidPrivateKeyFileError

        store = '{"private_key": "AAAA", "salt": "AAAAAAAAAAAAAAAAAAAAAA==", "ops": 3, "mem": 8192}'
        crypto = make_crypto(password)
        assert not crypto.set_private_key(store)
        assert isinstance(crypto.private_key_error, InvalidPrivateKeyFileError)
        assert crypto.private_key_store not in str(crypto.private_key_error)

    def test_set_private_key_with_wrong_password_names_no_file(self, private_key_json, tmp_path):
        from CryptoLibrary.utils import WrongPasswordError

        crypto = CryptoUtility(str(tmp_path / 'other'), password='wrong')
        assert not crypto.set_private_key(private_key_json)
        assert isinstance(crypto.private_key_error, WrongPasswordError)
        assert crypto.private_key_store not in str(crypto.private_key_error)

    def test_password_hash_file_without_hash_is_ignored(self, key_store, make_crypto):
        with open(key_store.password_hash_file, 'w', encoding='utf-8') as file:
            file.write('{"something": "else"}')
        assert make_crypto().password is None

    def test_undecodable_public_key_file(self, key_store, make_crypto):
        with open(key_store.public_key_file, 'w', encoding='utf-8') as file:
            file.write('a')
        crypto = make_crypto()
        assert crypto.import_public_key_from_file() is None
        with pytest.raises(AttributeError, match='No public key known'):
            crypto.encrypt_text('secret')

    @pytest.mark.parametrize('content', ['!!!', ''])
    def test_public_key_file_with_wrong_length_raises_value_error(
        self, key_store, make_crypto, content
    ):
        # Same exception type as in 0.4.2.
        with open(key_store.public_key_file, 'w', encoding='utf-8') as file:
            file.write(content)
        with pytest.raises(ValueError, match='32 bytes'):
            make_crypto().import_public_key_from_file()

    def test_missing_password_message_is_kept(self, key_store, make_crypto):
        with pytest.raises(AttributeError, match=r'No password found! Password must be set ahead!'):
            make_crypto().decrypt_text(key_store.encrypt_text('secret'))

    def test_permission_error_message(self, key_path, monkeypatch):
        monkeypatch.setattr(os, 'access', lambda path, mode: False)
        with pytest.raises(PermissionError, match=r'Permission Denied\. key_path: '):
            CryptoUtility(key_path)


class TestConstructorPassword:
    def test_password_argument_is_used(self, key_path, make_crypto, password):
        assert CryptoUtility(key_path, password=password).password == make_crypto(password).password

    def test_password_argument_decrypts(self, key_store, key_path, password):
        cipher = key_store.encrypt_text('secret')
        assert CryptoUtility(key_path, password=password).decrypt_text(cipher) == 'secret'

    def test_password_argument_overrides_saved_password(
        self, key_store_with_saved_password, key_path
    ):
        saved = key_store_with_saved_password.password
        assert CryptoUtility(key_path, password='other').password != saved


@pytest.mark.skipif(os.name != 'posix', reason='POSIX file permissions')
class TestFilePermissions:
    @pytest.fixture(autouse=True)
    def permissive_umask(self):
        old = os.umask(0o022)
        yield
        os.umask(old)

    @staticmethod
    def mode(path):
        return os.stat(path).st_mode & 0o777

    def test_created_key_directory_is_private(self, tmp_path):
        path = tmp_path / 'new_keys'
        CryptoUtility(str(path))
        assert self.mode(path) == 0o700

    def test_existing_key_directory_is_not_changed(self, key_path):
        os.chmod(key_path, 0o755)
        CryptoUtility(key_path)
        assert self.mode(key_path) == 0o755

    def test_private_key_and_password_hash_are_private(self, key_store_with_saved_password):
        crypto = key_store_with_saved_password
        assert self.mode(crypto.private_key_store) == 0o600
        assert self.mode(crypto.password_hash_file) == 0o600

    def test_overwritten_private_files_become_private(self, key_store_with_saved_password):
        crypto = key_store_with_saved_password
        os.chmod(crypto.private_key_store, 0o644)
        os.chmod(crypto.password_hash_file, 0o644)
        crypto.export_private_key_to_file()
        crypto.export_password_hash_to_file()
        assert self.mode(crypto.private_key_store) == 0o600
        assert self.mode(crypto.password_hash_file) == 0o600

    def test_public_key_stays_readable(self, key_store):
        assert self.mode(key_store.public_key_file) == 0o644


@pytest.mark.parametrize(
    'decorate', [lambda c: c + '\n', lambda c: f'  {c}  ', lambda c: c + '\r\n']
)
def test_decrypt_ignores_surrounding_whitespace(key_store, decorate):
    assert key_store.decrypt_text(decorate(key_store.encrypt_text('secret'))) == 'secret'


def test_key_derivation_failure_is_not_reported_as_wrong_password(
    key_store, make_crypto, password, monkeypatch
):
    """GitHub #19: libsodium fails e.g. when it cannot allocate the memory for argon2."""
    from nacl import exceptions

    from CryptoLibrary.utils import KeyDerivationError

    def failing_kdf(*args, **kwargs):
        raise exceptions.RuntimeError('Unexpected failure in key derivation')

    cipher = key_store.encrypt_text('secret')
    monkeypatch.setattr(pwhash.argon2i, 'kdf', failing_kdf)
    with pytest.raises(KeyDerivationError) as error:
        make_crypto(password).decrypt_text(cipher)
    # Same exception types as in 0.4.2, where the nacl RuntimeError propagated.
    assert isinstance(error.value, RuntimeError)
    assert isinstance(error.value, exceptions.CryptoError)
    message = str(error.value)
    assert 'Wrong password' not in message
    assert 'Unexpected failure in key derivation' in message
    assert 'MiB' in message

# Copyright 2018-  René Rohner
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#    http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

import json
import os
import re
from contextlib import suppress

from nacl import exceptions, pwhash, secret, utils
from nacl import hash as nacl_hash
from nacl.encoding import Base64Encoder, RawEncoder
from nacl.public import PrivateKey, PublicKey, SealedBox

DEFAULT_KEY_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), '../keys/')
PRIVATE_DIRECTORY_MODE = 0o700
PRIVATE_FILE_MODE = 0o600
NO_PRIVATE_KEY_MESSAGE = 'No private key known or found in file. Generate private key first!'
# Upper bounds for the argon2 parameters read from private_key.json, so that a manipulated file
# cannot make the key derivation exhaust memory or CPU. CryptoLibrary itself writes the
# "moderate" values (3 / 256 MiB).
MAX_OPSLIMIT = 4 * pwhash.argon2i.OPSLIMIT_SENSITIVE
MAX_MEMLIMIT = max(pwhash.argon2i.MEMLIMIT_SENSITIVE, pwhash.argon2id.MEMLIMIT_SENSITIVE)


class PrivateKeyError(AttributeError):
    """The private key could not be loaded.

    Inherits from ``AttributeError``, the error CryptoLibrary raised in these cases before,
    so existing error handling keeps working.
    """


class PrivateKeyNotFoundError(PrivateKeyError):
    """There is no private key file in the key path."""


class InvalidPrivateKeyFileError(PrivateKeyError):
    """The private key file is not a valid private key store."""


class KeyDerivationError(exceptions.RuntimeError):
    """libsodium could not derive the key from the password, e.g. for lack of memory.

    Inherits from ``nacl.exceptions.RuntimeError``, the error raised in this case before.
    """


class WrongPasswordError(PrivateKeyError):
    """The private key could not be decrypted with the given or saved password."""


def check_key_path(key_path) -> None:
    """Raises ``ValueError`` or ``PermissionError`` if ``key_path`` is not a usable directory."""
    if not key_path or not os.path.isdir(key_path):
        raise ValueError(f'key_path: "{key_path}" is not a valid directory!')
    if not os.access(key_path, os.W_OK | os.X_OK):
        raise PermissionError(
            f'Permission Denied. key_path: "{key_path}" is not writeable or not executable.'
        )


def _describe(key_file: str | None) -> str:
    return f'in "{key_file}"' if key_file else 'in the given private key store'


class CryptoUtility:
    PRIVATE_KEY_FILE = 'private_key.json'
    PUBLIC_KEY_FILE = 'public_key.key'
    PASSWORD_HASH_FILE = 'password_hash.json'  # noqa: S105 - a file name, not a password
    CIPHER_PATTERN = '^crypt:(.*)'

    def __init__(self, key_path=None, password=None):
        self.private_key = None
        self.public_key = None
        self.ops = pwhash.argon2id.OPSLIMIT_MODERATE
        self.mem = pwhash.argon2id.MEMLIMIT_MODERATE
        self.private_key_store = None
        self.public_key_file = None
        self.password_hash_file = None
        self._password_hash = None
        self.password = password
        self._key_path = None
        self._private_key_error = None
        if not key_path:
            self.key_path = DEFAULT_KEY_PATH
        else:
            self.key_path = key_path

    @property
    def key_path(self):
        check_key_path(self._key_path)
        return self._key_path

    @key_path.setter
    def key_path(self, key_path):
        if not os.path.isdir(key_path):
            try:
                os.mkdir(key_path, PRIVATE_DIRECTORY_MODE)
            except OSError as e:
                print(e)
        check_key_path(key_path)
        self._key_path = key_path
        self.private_key_store = os.path.join(self.key_path, self.PRIVATE_KEY_FILE)
        self.public_key_file = os.path.join(self.key_path, self.PUBLIC_KEY_FILE)
        self.password_hash_file = os.path.join(self.key_path, self.PASSWORD_HASH_FILE)

    @property
    def private_key_error(self) -> PrivateKeyError | None:
        """Why the last import of the private key failed, ``None`` if it did not fail."""
        return self._private_key_error

    @property
    def password(self):
        if not self._password_hash:
            self._import_password_hash_from_file(True)
        return self._password_hash

    @password.setter
    def password(self, password: str):
        if password and password != '':
            self._password_hash = self._base64(nacl_hash.sha512(str.encode(password), RawEncoder))

    def generate_key_pair(self):
        self.private_key = PrivateKey.generate()
        self.public_key = self.private_key.public_key

    def set_private_key(self, private_key_json):
        return self._decrypt_and_set_private_key(json.loads(private_key_json))

    def _write_bytes_as_b64_to_file(self, byte_sequence, file_path):
        b64bytes = self._base64(byte_sequence)
        with open(file_path, 'w') as key_file:
            key_file.write(b64bytes)
            return os.path.abspath(file_path)

    def _write_dict_as_json_file(self, dictionary, file_path):
        """Writes the private key store or the password hash, readable only by the owner."""
        descriptor = os.open(file_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, PRIVATE_FILE_MODE)
        with open(descriptor, 'w') as json_file:
            # O_CREAT only applies the mode to new files.
            with suppress(OSError):
                os.chmod(file_path, PRIVATE_FILE_MODE)
            json.dump(dictionary, json_file)
        return os.path.abspath(file_path)

    def _read_dict_from_json_file(self, file_path, silent=False):
        try:
            with open(file_path) as json_file:
                return json.load(json_file)
        except Exception as e:
            if not silent:
                print(f'Opening file: {file_path}')
                print(e)

    def _read_bytes_as_b64_from_file(self, file_path, silent=False):
        try:
            with open(file_path) as read_file:
                return Base64Encoder.decode(read_file.read())
        except Exception as e:
            if not silent:
                print(f'Opening file: {file_path}')
                print(e)

    def delete_password_hash_file(self):
        with suppress(FileNotFoundError):
            os.remove(self.password_hash_file)
            return True
        return False

    def delete_key_store(self):
        with suppress(FileNotFoundError):
            os.remove(self.private_key_store)
        self.delete_public_key_file()
        self.delete_password_hash_file()
        return True

    def delete_public_key_file(self):
        with suppress(FileNotFoundError):
            os.remove(self.public_key_file)
            return True
        return False

    def export_password_hash_to_file(self):
        if not self._password_hash:
            raise ValueError('No password hash found. Password must be set ahead!')
        if not self.key_path:
            raise ValueError('No valid path found.')
        return self._write_dict_as_json_file(
            {'password_hash': self.password}, self.password_hash_file
        )

    def _import_password_hash_from_file(self, silent=False):
        if not self.key_path:
            raise ValueError('No valid path found.')
        file_content = self._read_dict_from_json_file(self.password_hash_file, silent)
        if isinstance(file_content, dict) and isinstance(file_content.get('password_hash'), str):
            self._password_hash = file_content['password_hash']
            return True
        return False

    def export_public_key_to_file(self):
        if not self.public_key:
            raise ValueError('No public key found to export. Generate or set public key first!')
        return self._write_bytes_as_b64_to_file(self.public_key._public_key, self.public_key_file)

    def import_public_key_from_file(self):
        try:
            self.public_key = PublicKey(self._read_bytes_as_b64_from_file(self.public_key_file))
        except exceptions.TypeError as e:
            print(e)
        if self.public_key:
            return self._base64(self.public_key._public_key)
        return None

    def set_public_key(self, b64_public_key):
        self.public_key = PublicKey(Base64Encoder.decode(b64_public_key))

    def export_private_key_to_file(self):
        if not self.private_key:
            raise AttributeError(
                'No private key found to export. Generate or set private key first!'
            )
        salt = utils.random(pwhash.argon2i.SALTBYTES)
        secure_key = pwhash.argon2i.kdf(
            secret.SecretBox.KEY_SIZE,
            Base64Encoder.decode(self.password),
            salt,
            opslimit=self.ops,
            memlimit=self.mem,
        )
        private_key_store = {
            'private_key': self._encrypt_private_key(secure_key),
            'salt': self._base64(salt),
            'ops': self.ops,
            'mem': self.mem,
        }
        return self._write_dict_as_json_file(private_key_store, self.private_key_store)

    def import_private_key_from_file(self):
        """Loads the private key from ``private_key.json`` in the key path.

        Returns ``True`` on success and ``None`` if the password is wrong. Raises
        ``PrivateKeyNotFoundError`` if the file does not exist and
        ``InvalidPrivateKeyFileError`` if it is not a valid private key store.
        """
        self._private_key_error = None
        file_path = os.path.abspath(self.private_key_store)
        if not os.path.isfile(file_path):
            raise PrivateKeyNotFoundError(
                f'{NO_PRIVATE_KEY_MESSAGE} Private key file "{file_path}" does not exist. '
                + self._key_path_hint()
            )
        private_key_store = self._read_dict_from_json_file(self.private_key_store)
        result = self._decrypt_and_set_private_key(private_key_store, file_path)
        if isinstance(self._private_key_error, InvalidPrivateKeyFileError):
            raise self._private_key_error
        return result

    def _key_path_hint(self) -> str:
        if os.path.abspath(self._key_path) == os.path.abspath(DEFAULT_KEY_PATH):
            return (
                'This is the default key path. If your keys are stored somewhere else, set the '
                "'key_path' argument when importing CryptoLibrary."
            )
        return "Check the 'key_path' argument or generate a key pair."

    @staticmethod
    def _private_key_store_problem(private_key_store) -> str | None:
        """Returns why ``private_key_store`` is not usable, ``None`` if it looks valid."""
        if not isinstance(private_key_store, dict):
            return 'no JSON object'
        missing = [
            field
            for field in ('private_key', 'salt', 'ops', 'mem')
            if field not in private_key_store
        ]
        if missing:
            return f'missing {", ".join(missing)}'
        ops, mem = private_key_store['ops'], private_key_store['mem']
        if type(ops) is not int or not pwhash.argon2i.OPSLIMIT_MIN <= ops <= MAX_OPSLIMIT:
            return f'invalid ops: {ops!r}'
        if type(mem) is not int or not pwhash.argon2i.MEMLIMIT_MIN <= mem <= MAX_MEMLIMIT:
            return f'invalid mem: {mem!r}'
        if not all(isinstance(private_key_store[f], str) for f in ('private_key', 'salt')):
            return 'private_key and salt must be strings'
        return None

    def _invalid_store(self, reason: str, key_file: str | None) -> None:
        self._private_key_error = InvalidPrivateKeyFileError(
            f'{NO_PRIVATE_KEY_MESSAGE} Not a valid private key store {_describe(key_file)} '
            f'({reason}). Generate or set the key pair again.'
        )

    def _wrong_password(self, key_file: str | None) -> None:
        self._private_key_error = WrongPasswordError(
            f'{NO_PRIVATE_KEY_MESSAGE} Wrong password: the private key {_describe(key_file)} could '
            'not be decrypted. Check the password given to CryptoLibrary or the saved password '
            '(password_hash.json).'
        )

    def _encrypt_private_key(self, secure_key):
        box = secret.SecretBox(secure_key)
        return self._base64(box.encrypt(self.private_key._private_key))

    def _decrypt_and_set_private_key(self, private_key_store, key_file=None):
        """Returns ``True`` on success, otherwise ``None`` and sets ``private_key_error``."""
        self._private_key_error = None
        problem = self._private_key_store_problem(private_key_store)
        if problem:
            self._invalid_store(problem, key_file)
            return None
        if not self.password:
            raise AttributeError(
                'No password found! Password must be set ahead! Give the password of the private '
                'key when importing CryptoLibrary (an empty value is ignored) or save it with the '
                f'CryptoLibrary command line tool. Key path: "{os.path.abspath(self._key_path)}".'
            )
        try:
            salt = Base64Encoder.decode(private_key_store['salt'])
            encrypted = Base64Encoder.decode(private_key_store['private_key'])
            secure_key = pwhash.argon2i.kdf(
                secret.SecretBox.KEY_SIZE,
                Base64Encoder.decode(self.password),
                salt,
                opslimit=private_key_store['ops'],
                memlimit=private_key_store['mem'],
            )
            decrypted = secret.SecretBox(secure_key).decrypt(encrypted)
            private_key = PrivateKey(decrypted)
        except exceptions.RuntimeError as e:
            # Must be handled before CryptoError, which is a base class of it.
            raise KeyDerivationError(
                f'{e}. Deriving the key for the private key {_describe(key_file)} needs '
                f'{private_key_store["mem"] // 2**20} MiB of memory. Make sure that much memory '
                'can be allocated, or set the key pair again on a machine where it works.'
            ) from e
        except (ValueError, TypeError) as e:
            # nacl.exceptions.ValueError and binascii.Error are ValueErrors as well.
            print(e)
            self._invalid_store(str(e), key_file)
            return None
        except exceptions.CryptoError as e:
            print(e)
            self._wrong_password(key_file)
            return None
        self.private_key = private_key
        self.public_key = private_key.public_key
        return True

    def encrypt_text(self, text: str):
        if not self.public_key:
            self.import_public_key_from_file()
        if not self.public_key:
            raise AttributeError('No public key known. Import public key first!')
        sealed_box = SealedBox(self.public_key)
        cipher_byte = sealed_box.encrypt(str.encode(text))
        return f'crypt:{self._base64(cipher_byte)}'

    def decrypt_text(self, cipher_text):
        cipher_text = cipher_text.strip()
        if not self.private_key:
            self.import_private_key_from_file()
        if not self.private_key:
            raise self._private_key_error or AttributeError(NO_PRIVATE_KEY_MESSAGE)
        unseal_box = SealedBox(self.private_key)
        if re.fullmatch(self.CIPHER_PATTERN, cipher_text):
            cipher_text = re.search(self.CIPHER_PATTERN, cipher_text).group(1)
        return unseal_box.decrypt(Base64Encoder.decode(cipher_text)).decode('utf-8')

    def _base64(self, data: bytes):
        return Base64Encoder.encode(data).decode('ASCII')

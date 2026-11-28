"""Helper library that creates a throw-away key pair for the acceptance tests.

Plain texts are generated here and only returned encrypted, so they never appear as
keyword arguments in the logs. Every plain text contains ``CANARY_MARKER``;
``atest/check_leaks.py`` fails the run if that marker shows up in ``output.xml``.
"""

import secrets
import tempfile
from pathlib import Path

from nacl import pwhash
from robot.api.deco import keyword, library
from robot.libraries.BuiltIn import BuiltIn
from robot.running.context import EXECUTION_CONTEXTS

from CryptoLibrary.utils import CryptoUtility

CANARY_MARKER = 'LeakCanary'
PASSWORD = 'acceptance-test-password'


def key_path_for(output_dir: str, name: str) -> Path:
    """``<output_dir>/<name>`` in a test run, else an existing temporary directory.

    Tools such as an IDE language server import variable files and libraries without running
    the tests, with ``${OUTPUT_DIR}`` pointing to the project root. CryptoLibrary creates its
    ``key_path`` on import, so a real path would leave empty key directories there.
    """
    if EXECUTION_CONTEXTS.current is None:
        return Path(tempfile.gettempdir())
    return Path(output_dir) / name


def create_key_store(key_path: Path, save_password: bool = False) -> CryptoUtility:
    """Creates a key pair with the cheapest argon2 parameters in ``key_path``."""
    crypto = CryptoUtility(str(key_path))
    crypto.ops = pwhash.argon2i.OPSLIMIT_MIN
    crypto.mem = pwhash.argon2i.MEMLIMIT_MIN
    crypto.password = PASSWORD
    crypto.generate_key_pair()
    crypto.export_private_key_to_file()
    crypto.export_public_key_to_file()
    if save_password:
        crypto.export_password_hash_to_file()
    else:
        crypto.delete_password_hash_file()
    return crypto


def encrypt_new_secret(crypto: CryptoUtility, length: int = 24) -> str:
    """Returns the cipher text of a new random secret that contains the canary marker."""
    return crypto.encrypt_text(f'{CANARY_MARKER}{secrets.token_urlsafe(length)}')


@library(scope='GLOBAL')
class TestKeyStore:
    def __init__(self):
        self._crypto = None

    @keyword
    def create_test_key_store(self, save_password: bool = False) -> str:
        """Creates a key pair in ``${OUTPUT_DIR}/keys`` and returns that path."""
        key_path = Path(BuiltIn().get_variable_value('${OUTPUT_DIR}')) / 'keys'
        self._crypto = create_key_store(key_path, save_password)
        return str(key_path)

    @keyword
    def get_test_key_password(self) -> str:
        return PASSWORD

    @keyword
    def create_encrypted_secret(self, length: int = 24) -> str:
        """Returns the cipher text of a new random secret that contains the canary marker."""
        return encrypt_new_secret(self._crypto, length)

"""Variable file with encrypted values, like a ``*** Variables ***`` section of a user.

Usage: ``Variables    resources/EncryptedVariables.py    ${OUTPUT_DIR}    <name>    [<prefix>]``

Creates a throw-away key pair in ``<output_dir>/<name>`` when the suite is parsed, so cipher
texts exist before any keyword runs.
"""

from pathlib import Path

from robot.running.context import EXECUTION_CONTEXTS
from TestKeyStore import PASSWORD, create_key_store, encrypt_new_secret

VARIABLE_NAMES = ('CRYPTO_KEYPATH', 'CRYPTO_PASSWORD', 'SYS_PASSWORD')


def get_variables(output_dir: str, name: str = 'variable_file_keys', prefix: str = '') -> dict:
    if EXECUTION_CONTEXTS.current is None:
        # Imported by a tool (e.g. an IDE language server), not by a test run:
        # do not create key stores wherever its ${OUTPUT_DIR} points to.
        return {f'{prefix}{variable}': 'crypt:' for variable in VARIABLE_NAMES}
    key_path = Path(output_dir) / name
    crypto = create_key_store(key_path)
    return {
        f'{prefix}CRYPTO_KEYPATH': str(key_path),
        f'{prefix}CRYPTO_PASSWORD': PASSWORD,
        f'{prefix}SYS_PASSWORD': encrypt_new_secret(crypto),
    }

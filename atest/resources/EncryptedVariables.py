"""Variable file with encrypted values, like a ``*** Variables ***`` section of a user.

Usage: ``Variables    resources/EncryptedVariables.py    ${OUTPUT_DIR}    <name>``

Creates a throw-away key pair in ``<output_dir>/<name>`` when the suite is parsed, so cipher
texts exist before any keyword runs.
"""

from pathlib import Path

from TestKeyStore import PASSWORD, create_key_store, encrypt_new_secret


def get_variables(output_dir: str, name: str = 'variable_file_keys') -> dict:
    key_path = Path(output_dir) / name
    crypto = create_key_store(key_path)
    return {
        'CRYPTO_KEYPATH': str(key_path),
        'CRYPTO_PASSWORD': PASSWORD,
        'SYS_PASSWORD': encrypt_new_secret(crypto),
    }

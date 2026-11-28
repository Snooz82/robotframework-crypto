"""Variable file with encrypted values, like a ``*** Variables ***`` section of a user.

Usage: ``Variables    resources/EncryptedVariables.py    ${OUTPUT_DIR}    <name>    [<prefix>]``

Creates a throw-away key pair in ``<output_dir>/<name>`` when the suite is parsed, so cipher
texts exist before any keyword runs.
"""

from pathlib import Path

from robot.running.context import EXECUTION_CONTEXTS
from TestKeyStore import (
    CANARY_MARKER,
    PASSWORD,
    create_key_store,
    encrypt_new_secret,
    key_path_for,
)

# Robot Framework syntax in a secret must reach keywords unchanged, never be resolved (#51).
ROBOT_SYNTAX = 'a=b ${NOT_A_VARIABLE} @{x} &{y} %{HOME} \\n back\\slash # comment'


def get_variables(output_dir: str, name: str = 'variable_file_keys', prefix: str = '') -> dict:
    key_path = key_path_for(output_dir, name)
    marker = (Path(output_dir) / f'{name}_expression_was_evaluated').as_posix()
    # Imported by a tool (e.g. an IDE language server) instead of a test run: do not create
    # key stores wherever its ${OUTPUT_DIR} points to.
    crypto = create_key_store(key_path) if EXECUTION_CONTEXTS.current is not None else None

    def encrypted(text: str | None = None) -> str:
        """A new random canary secret, or ``text``, encrypted."""
        if crypto is None:
            return 'crypt:'
        return encrypt_new_secret(crypto) if text is None else crypto.encrypt_text(text)

    variables = {
        'CRYPTO_KEYPATH': str(key_path),
        'CRYPTO_PASSWORD': PASSWORD,
        'SYS_PASSWORD': encrypted(),
        # Starts with "received=", which must not become a named argument "received".
        'ROBOT_SYNTAX_PASSWORD': encrypted(f'received={CANARY_MARKER} {ROBOT_SYNTAX}'),
        'ROBOT_SYNTAX': ROBOT_SYNTAX,
        # A secret that is an inline Python expression must never be evaluated (#51).
        'EXPRESSION_PASSWORD': encrypted(
            f"${{{{ __import__('pathlib').Path(r'{marker}').touch() }}}}"
        ),
        'EXPRESSION_MARKER': marker,
    }
    return {f'{prefix}{key}': value for key, value in variables.items()}

"""Variable file with the key path of a suite.

Usage: ``Variables    resources/KeyPath.py    ${OUTPUT_DIR}    [<name>]``

Sets ``${KEY_PATH}`` to ``<output_dir>/<name>`` in a test run. Tools that only analyse the
suite get an existing temporary directory, so importing CryptoLibrary with
``key_path=${KEY_PATH}`` creates no directories in the project.
"""

from TestKeyStore import key_path_for


def get_variables(output_dir: str, name: str = 'keys') -> dict:
    return {'KEY_PATH': str(key_path_for(output_dir, name))}

*** Settings ***
Documentation       Acceptance tests for CryptoLibrary.
...
...                 Every suite works with a throw-away key pair in ``${OUTPUT_DIR}/keys``.
...                 Run them with ``invoke atest``, which also checks ``output.xml`` for leaked
...                 secrets with ``atest/check_leaks.py``.

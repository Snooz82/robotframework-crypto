*** Settings ***
Documentation       GitHub #28: ``decrypt_on_use=True`` together with ``variable_decryption=True``:
...                 variables are decrypted at suite and test start as before, and cipher texts
...                 that come up later are decrypted when a keyword gets them.

Library             ../resources/TestKeyStore.py
Library             CryptoLibrary    acceptance-test-password    variable_decryption=True
...                     decrypt_on_use=True    key_path=${OUTPUT_DIR}/keys

Suite Setup         Prepare Secret


*** Test Cases ***
Variables Are Decrypted At Test Start
    Should Be True    not $SUITE_SECRET.startswith('crypt:')

Cipher Texts Created During The Test Are Decrypted On Use
    ${runtime_cipher}    Create Encrypted Secret
    Should Be True    $runtime_cipher.startswith('crypt:')
    Should Not Start With    ${runtime_cipher}    crypt:


*** Keywords ***
Prepare Secret
    Create Test Key Store
    ${cipher}    Create Encrypted Secret
    Set Suite Variable    ${SUITE_SECRET}    ${cipher}

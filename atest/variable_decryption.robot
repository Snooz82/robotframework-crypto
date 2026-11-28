*** Settings ***
Documentation       ``variable_decryption=True`` decrypts all ``crypt:`` variables automatically.

Variables           resources/KeyPath.py    ${OUTPUT_DIR}
Library             resources/TestKeyStore.py
Library             CryptoLibrary    variable_decryption=True    key_path=${KEY_PATH}

Suite Setup         Prepare Secrets


*** Variables ***
${PUBLIC}       not encrypted


*** Test Cases ***
Suite Variables Are Decrypted At Test Start
    Should Not Start With    ${SECRET}    crypt:
    Log    The secret is ${SECRET}

Plain Variables Are Untouched
    Should Be Equal    ${PUBLIC}    not encrypted


*** Keywords ***
Prepare Secrets
    Create Test Key Store    save_password=True
    ${cipher}    Create Encrypted Secret
    Set Suite Variable    ${SECRET}    ${cipher}

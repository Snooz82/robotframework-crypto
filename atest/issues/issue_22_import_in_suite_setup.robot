*** Settings ***
Documentation       GitHub #22: ``variable_decryption=True`` must also decrypt variables when
...                 CryptoLibrary is imported with ``Import Library`` in a Suite Setup.
...
...                 Same structure as in the issue: encrypted variables from the Settings
...                 section, ``Run Keywords    Setup Crypto    AND    Login`` and default arguments.

Variables           ../resources/EncryptedVariables.py    ${OUTPUT_DIR}    keys_issue_22

Suite Setup         Run Keywords    Setup Crypto    AND    Login


*** Test Cases ***
Login In Suite Setup Got The Decrypted Password
    [Documentation]    The Suite Setup fails if ``Login`` gets the cipher text.
    Should Not Start With    ${SYS_PASSWORD}    crypt:

Arguments Of The Importing Keyword Stay Local
    Variable Should Not Exist    ${local_secret}

Login In A Test
    Login


*** Keywords ***
Setup Crypto
    [Arguments]    ${keyPath}=${CRYPTO_KEYPATH}    ${local_secret}=${SYS_PASSWORD}
    Import Library    CryptoLibrary    ${CRYPTO_PASSWORD}
    ...    key_path=${keyPath}    variable_decryption=True

Login
    [Arguments]    ${username}=TestUser    ${password}=${SYS_PASSWORD}
    Should Not Start With    ${password}    crypt:
    Log    ${username} logs in with ${password}

*** Settings ***
Documentation       GitHub #22: a wrong password at a late import must not make ``Import Library``
...                 fail. As with an import in the Settings section, the error is only reported.

Variables           ../resources/EncryptedVariables.py    ${OUTPUT_DIR}    keys_issue_22_wrong

Suite Setup         Import Library    CryptoLibrary    wrong-password
...                     key_path=${CRYPTO_KEYPATH}    variable_decryption=True


*** Test Cases ***
Suite Setup Passes Despite The Wrong Password
    Should Start With    ${SYS_PASSWORD}    crypt:

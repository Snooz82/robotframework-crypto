*** Settings ***
Documentation       Run by issue_23_undecryptable_variable.robot in a separate process.

Variables           ../../resources/EncryptedVariables.py    ${OUTPUT_DIR}    keys
# Encrypted with another key pair, like in GitHub #23.
Variables           ../../resources/EncryptedVariables.py    ${OUTPUT_DIR}    other_keys    OTHER_
Library             CryptoLibrary    ${CRYPTO_PASSWORD}    variable_decryption=True
...                     key_path=${CRYPTO_KEYPATH}


*** Variables ***
${FROM_OTHER_KEY_PAIR}      ${OTHER_SYS_PASSWORD}
${SAME_VALUE_AS_ABOVE}      ${OTHER_SYS_PASSWORD}
${NOT_A_CIPHER_TEXT}        crypt:dGhpcyBpcyBub3QgYSBjaXBoZXIgdGV4dA==


*** Test Cases ***
First
    Should Not Start With    ${SYS_PASSWORD}    crypt:

Second
    Should Not Start With    ${SYS_PASSWORD}    crypt:

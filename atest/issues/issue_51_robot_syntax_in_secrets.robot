*** Settings ***
Documentation       GitHub #51: ``variable_decryption=True`` must not resolve Robot Framework
...                 syntax (``${...}``, ``\\``, ``@{...}``, ``=`` ...) in decrypted secrets.

Library             OperatingSystem
Variables           ../resources/EncryptedVariables.py    ${OUTPUT_DIR}    keys_issue_51
Library             CryptoLibrary    ${CRYPTO_PASSWORD}    variable_decryption=True
...                     key_path=${CRYPTO_KEYPATH}


*** Test Cases ***
Secret With Robot Framework Syntax Is Decrypted Unchanged
    Should Start With    ${ROBOT_SYNTAX_PASSWORD}    received=
    Should End With    ${ROBOT_SYNTAX_PASSWORD}    ${ROBOT_SYNTAX}

Other Variables Are Decrypted As Well
    Should Not Start With    ${SYS_PASSWORD}    crypt:

Secret That Is An Inline Python Expression Is Never Evaluated
    [Documentation]    The value is read again at every test start; it must not be evaluated.
    Should Start With    ${EXPRESSION_PASSWORD}    \${{
    File Should Not Exist    ${EXPRESSION_MARKER}

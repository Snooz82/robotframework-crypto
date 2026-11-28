*** Settings ***
Documentation       GitHub #28: with ``decrypt_on_use=True`` variables stay encrypted and a value is
...                 decrypted when a keyword gets it as a complete argument value.

Variables           ../resources/EncryptedVariables.py    ${OUTPUT_DIR}    keys_issue_28
Library             CryptoLibrary    ${CRYPTO_PASSWORD}    decrypt_on_use=True
...                     key_path=${CRYPTO_KEYPATH}


*** Test Cases ***
Variables Stay Encrypted
    Should Be True    $SYS_PASSWORD.startswith('crypt:')

Complete Argument Value Is Decrypted
    Should Not Start With    ${SYS_PASSWORD}    crypt:

Named Argument Value Is Decrypted
    Check Received    received=${SYS_PASSWORD}    expected=${SYS_PASSWORD}

Argument Of A User Keyword Is Decrypted
    Login    ${SYS_PASSWORD}

Robot Framework Syntax In The Secret Is Not Resolved
    [Documentation]    The secret starts with ``received=`` and contains ``${...}``, ``\\`` etc.
    Check Received    ${ROBOT_SYNTAX_PASSWORD}    ends_with=${ROBOT_SYNTAX}
    Check Received    received=${ROBOT_SYNTAX_PASSWORD}    ends_with=${ROBOT_SYNTAX}

Own Keywords Get The Cipher Text
    ${plain}    Get Decrypted Text    ${SYS_PASSWORD}
    Should Not Start With    ${plain}    crypt:

Cipher Text Inside A Longer Value Is Not Decrypted
    [Documentation]    Documented limitation: only complete argument values are decrypted.
    Should Start With    Bearer ${SYS_PASSWORD}    Bearer crypt:

Name Equals Value Is Only Split For Real Named Arguments
    [Documentation]    ``Should Start With`` has no argument ``token``, so this is a positional
    ...    value that only contains a cipher text.
    Should Start With    token=${SYS_PASSWORD}    token=crypt:

Keywords Run By Other Keywords Get The Decrypted Value
    Run Keyword    Login    ${SYS_PASSWORD}
    Wait Until Keyword Succeeds    2x    1ms    Login    ${SYS_PASSWORD}
    Run Keywords    Login    ${SYS_PASSWORD}    AND    Login    ${SYS_PASSWORD}

Own Keywords Work When Run By Other Keywords
    ${plain}    Run Keyword    Get Decrypted Text    ${SYS_PASSWORD}
    Should Not Start With    ${plain}    crypt:
    ${plain}    Run Keyword    CryptoLibrary.Get Decrypted Text    ${SYS_PASSWORD}
    Should Not Start With    ${plain}    crypt:

Decrypted Values Are Concealed
    [Documentation]    ``invoke atest`` fails if a secret shows up in output.xml.
    Log    ${SYS_PASSWORD}
    Log    ${ROBOT_SYNTAX_PASSWORD}


*** Keywords ***
Check Received
    [Arguments]    ${received}    ${expected}=${NONE}    ${ends_with}=${NONE}
    Should Not Start With    ${received}    crypt:
    IF    $expected is not None    Should Be Equal    ${received}    ${expected}
    IF    $ends_with is not None    Should End With    ${received}    ${ends_with}

Login
    [Arguments]    ${password}
    Should Not Start With    ${password}    crypt:

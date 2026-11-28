*** Settings ***
Documentation       GitHub #14: ``Input Password`` of the SeleniumLibrary plugin must use the
...                 password and ``key_path`` given to the CryptoLibrary import.

Variables           ../resources/EncryptedVariables.py    ${OUTPUT_DIR}    keys_issue_14
Library             CryptoLibrary    ${CRYPTO_PASSWORD}    key_path=${CRYPTO_KEYPATH}
Library             SeleniumLibrary    plugins=CryptoLibrary.Plugin
Library             ../resources/FakeTextField.py

Test Setup          Use Fake Text Field


*** Test Cases ***
Input Password Decrypts With The Password Of The Library Import
    Input Password    id:password    ${SYS_PASSWORD}
    ${plain}    Get Decrypted Text    ${SYS_PASSWORD}
    Typed Text Should Be    ${plain}

Plain Text Passwords Are Typed Unchanged
    Input Password    id:password    not encrypted
    Typed Text Should Be    not encrypted

Missing Password Is Reported Clearly
    [Documentation]    E.g. an empty ``%{PRIVATE_KEY_PASSWORD}``: an empty password is ignored.
    Import Library    CryptoLibrary    ${EMPTY}    key_path=${CRYPTO_KEYPATH}    AS    CryptoWithoutPassword
    Run Keyword And Expect Error    *No password found! Password must be set ahead! *save it*
    ...    CryptoWithoutPassword.Get Decrypted Text    ${SYS_PASSWORD}

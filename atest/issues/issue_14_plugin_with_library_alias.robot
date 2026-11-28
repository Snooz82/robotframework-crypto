*** Settings ***
Documentation       GitHub #14: the plugin also finds CryptoLibrary when it is imported with
...                 an alias.

Variables           ../resources/EncryptedVariables.py    ${OUTPUT_DIR}    keys_issue_14_alias
Library             CryptoLibrary    ${CRYPTO_PASSWORD}    key_path=${CRYPTO_KEYPATH}    AS    Crypto
Library             SeleniumLibrary    plugins=CryptoLibrary.Plugin
Library             ../resources/FakeTextField.py

Test Setup          Use Fake Text Field


*** Test Cases ***
Input Password Decrypts With The Password Of The Aliased Import
    Input Password    id:password    ${SYS_PASSWORD}
    ${plain}    Crypto.Get Decrypted Text    ${SYS_PASSWORD}
    Typed Text Should Be    ${plain}

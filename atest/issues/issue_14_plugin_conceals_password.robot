*** Settings ***
Documentation       GitHub #14: a password that the plugin decrypts is concealed in the logs.
...                 Separate suite, so that no other test decrypts the value first.
...                 ``invoke atest`` fails if the typed secret shows up in output.xml.

Variables           ../resources/EncryptedVariables.py    ${OUTPUT_DIR}    keys_issue_14_conceal
Library             CryptoLibrary    ${CRYPTO_PASSWORD}    key_path=${CRYPTO_KEYPATH}
Library             SeleniumLibrary    plugins=CryptoLibrary.Plugin
Library             ../resources/FakeTextField.py

Test Setup          Use Fake Text Field


*** Test Cases ***
Password Typed By The Plugin Is Concealed In Logs
    Input Password    id:password    ${SYS_PASSWORD}
    Log Typed Text

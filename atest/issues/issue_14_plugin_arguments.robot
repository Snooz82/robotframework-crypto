*** Settings ***
Documentation       GitHub #14: the plugin can get ``key_path`` and ``password`` as plugin
...                 arguments, e.g. when CryptoLibrary itself is not imported.

Variables           ../resources/EncryptedVariables.py    ${OUTPUT_DIR}    keys_issue_14_args
Library             SeleniumLibrary
...                     plugins=CryptoLibrary.Plugin;key_path=${CRYPTO_KEYPATH};password=${CRYPTO_PASSWORD}
Library             ../resources/FakeTextField.py

Test Setup          Use Fake Text Field


*** Test Cases ***
Input Password Decrypts With The Plugin Arguments
    Input Password    id:password    ${SYS_PASSWORD}
    Typed Text Should Be Plain Text Of    ${SYS_PASSWORD}    ${CRYPTO_KEYPATH}    ${CRYPTO_PASSWORD}

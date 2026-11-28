*** Settings ***
Documentation       GitHub #29: "Set key pair from string" in the CryptoLibrary CLI accepts the
...                 path of a private_key.json as well as its content, and explains the expected
...                 input otherwise.

Library             OperatingSystem
Library             ../resources/CliDriver.py
Library             ../resources/TestKeyStore.py


*** Variables ***
@{SET_KEY_PAIR}     questions=Open config    questions=Configure key pair    questions=Set key pair from string
@{LEAVE}            questions=Back    questions=Back    questions=Quit


*** Test Cases ***
Key Pair Is Imported From The Path Of private_key.json
    ${source}    Create Test Key Store
    ${password}    Get Test Key Password
    ${target}    Empty Key Path    keys_issue_29_path
    Run CryptoLibrary CLI    ${target}    @{SET_KEY_PAIR}
    ...    private_key_store=${source}/private_key.json|password=${password}
    ...    new_pwd=No    save_pwd=No    @{LEAVE}
    CLI Output Should Contain    Key pair successfully generated!
    File Should Exist    ${target}/private_key.json
    File Should Exist    ${target}/public_key.key

Key Pair Is Still Imported From The Content Of private_key.json
    ${source}    Create Test Key Store
    ${password}    Get Test Key Password
    ${content}    Get File    ${source}/private_key.json
    ${target}    Empty Key Path    keys_issue_29_content
    Run CryptoLibrary CLI    ${target}    @{SET_KEY_PAIR}
    ...    private_key_store=${content}|password=${password}
    ...    new_pwd=No    save_pwd=No    @{LEAVE}
    File Should Exist    ${target}/private_key.json

Invalid Input Is Explained
    ${target}    Empty Key Path    keys_issue_29_invalid
    Run CryptoLibrary CLI    ${target}    @{SET_KEY_PAIR}
    ...    private_key_store=/does/not/exist/private_key.json|password=anything    @{LEAVE}
    CLI Output Should Contain    Paste the content of private_key.json or enter its path
    File Should Not Exist    ${target}/private_key.json


File That Is Not A Key Store Is Explained
    ${target}    Empty Key Path    keys_issue_29_not_json
    Create Binary File    ${target}/latin1.json    \xff\xfe not a key store
    Run CryptoLibrary CLI    ${target}    @{SET_KEY_PAIR}
    ...    private_key_store=${target}/latin1.json|password=anything    @{LEAVE}
    CLI Output Should Contain    is not a valid private key store
    File Should Not Exist    ${target}/private_key.json

Key Path Directory Is Accepted
    ${source}    Create Test Key Store
    ${password}    Get Test Key Password
    ${target}    Empty Key Path    keys_issue_29_directory
    Run CryptoLibrary CLI    ${target}    @{SET_KEY_PAIR}
    ...    private_key_store=${source}|password=${password}
    ...    new_pwd=No    save_pwd=No    @{LEAVE}
    File Should Exist    ${target}/private_key.json


*** Keywords ***
Empty Key Path
    [Arguments]    ${name}
    ${path}    Set Variable    ${OUTPUT_DIR}${/}${name}
    Remove Directory    ${path}    recursive=True
    Create Directory    ${path}
    RETURN    ${path}

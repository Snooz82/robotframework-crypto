*** Settings ***
Documentation       GitHub #15: "Generate key pair" in the CryptoLibrary CLI asks whether to
...                 replace a key pair only if one exists, and only replaces it on "Yes".

Library             OperatingSystem
Library             ../resources/CliDriver.py
Library             ../resources/TestKeyStore.py


*** Variables ***
@{GENERATE}         questions=Open config    questions=Configure key pair    questions=Generate key pair
@{LEAVE}            questions=Back    questions=Back    questions=Quit
${PASSWORDS}        password1=new-password|password2=new-password


*** Test Cases ***
Generate Without Existing Key Pair Does Not Ask To Replace
    ${key_path}    Set Variable    ${OUTPUT_DIR}/keys_issue_15_new
    Remove Directory    ${key_path}    recursive=True
    Run CryptoLibrary CLI    ${key_path}    @{GENERATE}    save_pwd=No    ${PASSWORDS}    @{LEAVE}
    CLI Should Not Have Asked    regenerate
    CLI Should Not Have Asked    Replace
    File Should Exist    ${key_path}/private_key.json
    CLI Output Should Contain    Key pair successfully generated!

Existing Key Pair Is Kept When Not Replaced
    ${key_path}    Create Test Key Store
    ${before}    Get File    ${key_path}/private_key.json
    Run CryptoLibrary CLI    ${key_path}    @{GENERATE}    regenerate=No    @{LEAVE}
    CLI Should Have Asked    A key pair already exists in
    ${after}    Get File    ${key_path}/private_key.json
    Should Be Equal    ${before}    ${after}

Existing Key Pair Is Replaced On Yes
    ${key_path}    Create Test Key Store
    ${before}    Get File    ${key_path}/private_key.json
    Run CryptoLibrary CLI    ${key_path}    @{GENERATE}    regenerate=Yes|save_pwd=No    ${PASSWORDS}
    ...    @{LEAVE}
    CLI Should Have Asked    Replace it?
    ${after}    Get File    ${key_path}/private_key.json
    Should Not Be Equal    ${before}    ${after}

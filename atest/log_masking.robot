*** Settings ***
Documentation       Decrypted values must never show up in the logs.

Library             resources/TestKeyStore.py
Library             CryptoLibrary    acceptance-test-password    key_path=${OUTPUT_DIR}/keys
Library             Collections

Suite Setup         Prepare Secrets


*** Test Cases ***
Assignments Are Masked
    ${decrypted}    Get Decrypted Text    ${CIPHER}
    ${assigned}    Set Variable    ${decrypted}
    Should Be Equal    ${decrypted}    ${assigned}
    Log    ${assigned}
    Log To Console    The console is not part of output.xml

Long Values Are Masked
    ${long_decrypted}    Get Decrypted Text    ${LONG_CIPHER}
    # Canary marker (10 characters) + token_urlsafe(600) (800 characters).
    Length Should Be    ${long_decrypted}    810
    Log    prefix ${long_decrypted} suffix

Collections Are Masked
    ${decrypted}    Get Decrypted Text    ${CIPHER}
    ${long_decrypted}    Get Decrypted Text    ${LONG_CIPHER}
    @{dec_list}    Create List    ${long_decrypted}    ${decrypted}
    Log    ${dec_list}
    &{dict}    Create Dictionary    value=${decrypted}
    &{copy}    Set Variable    ${dict}
    Dictionaries Should Be Equal    ${dict}    ${copy}

Control Structures Are Masked
    [Documentation]    Masking FOR loop variables needs the RF 7 ``start_for_iteration`` listener.
    [Tags]    require-rf7
    ${decrypted}    Get Decrypted Text    ${CIPHER}
    @{dec_list}    Create List    ${decrypted}    ${decrypted}
    FOR    ${a}    ${b}    IN ZIP    ${dec_list}    ${dec_list}
        Should Be Equal    ${a}    ${b}
    END
    FOR    ${item}    IN    @{dec_list}
        Log    ${item}
    END
    ${loops}    Set Variable    ${0}
    WHILE    $loops < 2
        ${loops}    Evaluate    $loops + 1
        ${copy}    Set Variable    ${decrypted}
    END

Concealed Text Is Masked
    [Documentation]    The derived value is created inline, so it is never logged before it is
    ...    concealed. Values logged before ``Conceal Text In Logs`` stay visible by design.
    ${decrypted}    Get Decrypted Text    ${CIPHER}
    Conceal Text In Logs    ${{$decrypted.upper()}}
    Log    ${{$decrypted.upper()}}
    ${upper}    Set Variable    ${{$decrypted.upper()}}

Logging Can Be Suppressed
    Suppress Logging
    Log    This message is not logged
    Unsuppress Logging
    Log    Logging is back


*** Keywords ***
Prepare Secrets
    Create Test Key Store
    ${cipher}    Create Encrypted Secret
    ${long_cipher}    Create Encrypted Secret    length=600
    Set Suite Variable    ${CIPHER}    ${cipher}
    Set Suite Variable    ${LONG_CIPHER}    ${long_cipher}

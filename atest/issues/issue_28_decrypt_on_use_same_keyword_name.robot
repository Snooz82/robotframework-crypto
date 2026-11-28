*** Settings ***
Documentation       GitHub #28: only the keywords of CryptoLibrary itself get the cipher text, not
...                 keywords of other libraries with the same name.

Variables           ../resources/EncryptedVariables.py    ${OUTPUT_DIR}    keys_issue_28_same_name
Library             CryptoLibrary    ${CRYPTO_PASSWORD}    decrypt_on_use=True
...                     key_path=${CRYPTO_KEYPATH}    AS    Crypto
Library             ../resources/SameNameKeywords.py


*** Test Cases ***
Keyword Of Another Library With The Same Name Gets The Decrypted Value
    ${value}    SameNameKeywords.Get Decrypted Text    ${SYS_PASSWORD}
    Should Not Start With    ${value}    crypt:

Keyword Of The Aliased CryptoLibrary Gets The Cipher Text
    ${plain}    Crypto.Get Decrypted Text    ${SYS_PASSWORD}
    Should Not Start With    ${plain}    crypt:

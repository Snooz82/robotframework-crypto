*** Settings ***
Documentation       GitHub #23: a variable that starts with ``crypt:`` but cannot be decrypted,
...                 e.g. because it was encrypted with another key pair, must not stop automatic
...                 decryption of the other variables and is reported once per variable.

Library             ../resources/NestedRobot.py


*** Test Cases ***
Undecryptable Variables Are Reported Once And Others Are Decrypted
    ${rc}    Run Nested Suite    ${CURDIR}/_nested/issue_23_suite.robot
    Should Be Equal As Integers    ${rc}    0    The other variables were not decrypted.
    Nested Warning Count Should Be    Variable \${FROM_OTHER_KEY_PAIR} looks encrypted    1
    Nested Warning Count Should Be    Variable \${SAME_VALUE_AS_ABOVE} looks encrypted    1
    Nested Warning Count Should Be    Variable \${NOT_A_CIPHER_TEXT} looks encrypted    1

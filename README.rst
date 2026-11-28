===================================================
robotframework-crypto
===================================================

CryptoLibrary is a library for secure password handling.
`project page <https://github.com/Snooz82/robotframework-crypto>`_

For more information about Robot Framework, see http://robotframework.org.

`Keyword Documentation <https://snooz82.github.io/robotframework-crypto/CryptoLibrary.html>`_

|

Installation
------------

CryptoLibrary requires Python >= 3.11 and Robot Framework >= 7.1.
If you have Python with pip installed, you can simply run:

``pip install --upgrade robotframework-crypto``

|

How it works
------------

CryptoLibrary uses asymmetric crypto with elliptic curve cryptography to store confidential data securely.

With the command ``CryptoLibrary`` in console/terminal you can generate a key pair
(private and public key) for your test env.
You will get the public key after generating.

This public key can now be used to encrypt every data you do not want to be public.
Passwords, personal data, etc.

You can use the command``CryptoClient`` on you computer where you want to encrypt data.

Encrypted Data will look like this:

``crypt:tIdr5s65+ggfJZl46pJgljioCUePUdZLozgiwquznw+xSlmzT3dcvfrTL9wIdRwmNOJuONT7FBW5``

This encrypted data can now be decrypted with CryptoLibrary within Robot Framework.

CryptoLibrary need the private_key_store.json for this.
This is what is generated as key pair.
Private key can be imported in test env with ``python -m CryptoLibrary`` .

|

Suppressing encrypted Text from Logs
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

All Data that is decrypted by CryptoLibrary is replaced in the log by ``***``
This works always and can not be disabled.
No need to use special keywords for this.

Concealed are log messages, variable assignments, FOR loop variables, failure messages of
keywords, tests and suites (also on the console), documentation, tags and metadata.
Escaped forms of a value, as in the ``repr`` of lists and dictionaries or in JSON, are
concealed as well.

Decrypting on use
~~~~~~~~~~~~~~~~~

With ``decrypt_on_use=True`` encrypted variables stay encrypted. A value is only decrypted at
the moment a keyword is called with it, so the plain text never ends up in a variable of the
suite or test, ``Log Variables`` or a variable that another suite can see.

**Only a complete argument value is decrypted:** a variable whose whole value is a cipher
text, or a literal cipher text, given as positional argument or as named argument that the
keyword accepts:

.. code :: robotframework

    Login    ${PASSWORD}                  # decrypted
    Login    password=${PASSWORD}         # decrypted, if Login has an argument "password"
    Login    crypt:nkpEPOVKfOko3t04Xx...  # decrypted

**Not decrypted** (the keyword gets the cipher text):

- a cipher text inside a longer value: ``Bearer ${TOKEN}``, ``${USER}:${PASSWORD}``,
  or ``token=${TOKEN}`` for a keyword without an argument ``token``
- list and dictionary variables or items: ``@{SECRETS}``, ``&{LOGIN}``, ``${LOGIN}[password]``
- extended variable syntax, e.g. ``${PASSWORD.strip()}``
- expressions: ``IF``/``WHILE`` conditions, ``Evaluate``, ``Should Be True``, ``${{ ... }}``
- ``VAR``, default values of user keyword arguments and keywords with embedded arguments
- the keywords of CryptoLibrary itself, e.g. ``Get Decrypted Text    ${PASSWORD}``

Keywords that run other keywords, e.g. ``Run Keyword`` or ``Wait Until Keyword Succeeds``,
get the decrypted value and pass it on. A keyword that gets a decrypted value can return it,
e.g. ``Set Variable``; such values are concealed in the logs like every decrypted value.
Together with ``variable_decryption=True``, variables are decrypted at suite and test start
as before, and cipher texts that come up later are decrypted on use.

Known limitations:

- Concealing only works in suites that import CryptoLibrary. A decrypted value that is passed
  on, e.g. with ``Set Global Variable``, is visible in suites without the import.
- ``Log To Console`` and ``Log`` with ``console=True`` write to the console directly. The
  console output is not concealed.
- Test names and ``GROUP`` names are written before CryptoLibrary is notified, so a secret in
  a name is visible.
- Failure messages are concealed before ``Run Keyword And Expect Error`` or ``TRY/EXCEPT``
  see them. Patterns that contain the plain value no longer match; match on ``***``
  or use a glob pattern instead.
- Values that were logged before ``Conceal Text In Logs`` was called stay visible.

|

Usage in Test
~~~~~~~~~~~~~

.. code :: robotframework

    *** Settings ***
    Resource    imports.resource
    Library     CryptoLibrary    %{private_key_password}    variable_decryption=False
    #private key which should be secret, should also be protected by a password

    *** Variables ***
    ${secret}=     KILL ALL HUMANS!!!
    ${enc_user}=   crypt:nkpEPOVKfOko3t04XxOupA+F/ANTEuR9aQuPaPeMBGBQenwYf6UNESEl9MWRKGuj60ZWd10=
    ${enc_pwd}=    crypt:TVpamLXCtrzRsl8UAgD0YuoY+lSJNV73+bTYhOP51zM1GQihgyCvSZ2CoGoKsUHLFjokyJLHxFzPEB4=

    *** Test Cases ***
    Valid Login
        Open Browser    ${BASE-URL}
        Suppress Logging                                  #disable Robot Framework logging
        ${var}=    set Variable   ${secret}
        Log    ${var}
        Unsuppress Logging                                #enable Robot Framework logging
        ${user}=    Get Decrypted Text    ${enc_user}     #decrypts cipher text and returns plain text
        Input Text      id:input_username    ${user}
        ${password}=    Get Decrypted Text    ${enc_pwd}  #decrypts cipher text and returns plain text
        Input Password    id:input_password    ${password}
        Click Button    id:button_login
        Page Should Contain Element    //a[text()='Logout']
        [Teardown]   Close Browser

in this case the decryption password for the private key.
It can also be saved on test env persistently as a hash.

**Be aware:** the saved password (``password_hash.json`` in the key path) unlocks the
private key just like the password itself. Protect it like the password: whoever can read
``private_key.json`` and ``password_hash.json`` can decrypt all secrets.

The parameter **variable_decryption** in the Library call, if set to true it will automatically decode ALL passwords defined in the variables section
and then ``"Get Decrypted Text"`` isn't needed.

|

Importing of CryptoLibrary
~~~~~~~~~~~~~~~~~~~~~~~~~~

+--------------------------+----------------------------------------------------------------------------------------------------------------------------------------------------------+
| **password:**            | Password for private key can be given as argument. This should be stored as secret! Use environment variables instead of hard coding it here.            |
+--------------------------+----------------------------------------------------------------------------------------------------------------------------------------------------------+
| **variable_decryption:** | If set to ``True`` all variables that are available on Test Suite or on Test Case start,                                                                 |
|                          | that contain a encrypted text, will be decrypted automatically.                                                                                          |
|                          | When CryptoLibrary is imported with ``Import Library``, e.g. in a Suite Setup, the variables of the                                                      |
|                          | current suite (or test) are decrypted during the import.                                                                                                 |
+--------------------------+----------------------------------------------------------------------------------------------------------------------------------------------------------+
| **key_path:**            | A path that defines where the key pair is stored physically.                                                                                             |
|                          | Path needs to be an absolute path or relative to the current working directory.                                                                          |
+--------------------------+----------------------------------------------------------------------------------------------------------------------------------------------------------+
| **decrypt_on_use:**      | If set to ``True``, a keyword argument whose complete value is a cipher text is decrypted                                                                |
|                          | when the keyword is called, e.g. ``Login    ${PASSWORD}`` or ``password=${PASSWORD}``.                                                                   |
|                          | Variables stay encrypted. Works alone or together with ``variable_decryption``.                                                                          |
|                          | See `Decrypting on use` for what is not decrypted.                                                                                                       |
+--------------------------+----------------------------------------------------------------------------------------------------------------------------------------------------------+

|

Menu walkthrough
----------------

|

CryptoLibrary Command Line Tool
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

This Command Line tool has to be used to create a key pair.
It can also show the public key and encrypt or decrypt data.

``python -m CryptoLibrary``::

 ? What do you want to do?  (Use arrow keys)
   Encrypt
   Decrypt
   Open config --->  ? What do you want to do?  (Use arrow keys)
   Quit                 Configure key pair    ----------------------------------------------------------------------------------------->  ? What do you want to do?  (Use arrow keys)
                        Configure public key  --->  ? What do you want to do?  (Use arrow keys)                                             Generate key pair
                        Back                          Set public key from string  --->   ? Input public_key as Base64:  ThePublicKey        Set key path
                                                      Get public key from string  --->   Public Key: ThePublicKey                           Set key pair from string
                                                      Delete public key           --->   ? Do you really want to delete public key?         Delete key pair
                                                      Back                                                                                  Save private key password
                                                                                                                                            Delete saved password
                                                                                                                                            Back
 ? What do you want to do?  (Use arrow keys)
   Encrypt     ------------------------------------------------------------------->   ? Enter the password to encrypt  YourPassword
   Decrypt     -----> ? Input encrypted cipher text:  crypt:TheEncryptedPassword      Encrypted password: (use inlc. "crypt:")
   Open config        ? Enter the password to decrypt  **********
   Quit               Your password is: YourPassword                                  crypt:TheEncryptedPassword=

To start using the CryptoLibrary, start ``python -m CryptoLibrary`` and choose ``Open config`` -> ``Configure key pair``-> ``Generate key pair``.

This generates the private and public keys in the ``private_key.json`` and ``public_key.key`` files.
The ``private_key.json`` is needed to decrypt the values on your test server and has to be copied manually or added through the CLI interface.
See ``Set key pair from...`` above.

Next you can encrypt the values needed on your test server, looking something like ``crypt:nkpEPOVKfOko3t04XxOupA+F/ANTEuR9aQuPaPeMBGBQenwYf6UNESEl9MWRKGuj60ZWd10=``

There are two options to decrypt your values in the robot file. When CryptoLibrary is loaded with ``variable_decryption=True``,
ALL variables defined in that section, will automatically get decrypted.
When the option is turned off (the default) the keyword ``Get Decrypted Text`` explicitly decrypts specific values.

|

CryptoClient Command Line Tool
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

This CryptoClient command line tool is the tool for all test designers that want to encrypt data.
I can only import and show the public key and encrypt data.

``python -m CryptoClient``::

 ? What do you want to do?  (Use arrow keys)
   Encrypt     --------------------------------------------------------------------------------------->   ? Enter the password to encrypt  YourPassword
   Open config -----> ? What do you want to do?  (Use arrow keys)                                           Encrypted password: (use inlc. "crypt:")
   Quit                 Set public key from string  --->   ? Input public_key as Base64:  ThePublicKey
                        Get public key from string  --->   Public Key: ThePublicKey                         crypt:TheEncryptedPassword
                        Delete public key           --->   ? Do you really want to delete public key?
                        Back

|

SeleniumLibrary Plugin
----------------------

CryptoLibrary.Plugin is a SeleniumLibrary Plugin.
When taken into usage, the ``Input Password`` Keyword can now handle decrypted cipher texts as well.

If CryptoLibrary is imported (also with an alias), the plugin uses its password and
``key_path`` and the typed password is concealed in the logs. Without the import, give them
as plugin arguments: ``plugins=CryptoLibrary.Plugin;key_path=<path>;password=<password>``.
Prefer the import: plugin arguments are not concealed in the logs, a password given there
is visible in the import line, and SeleniumLibrary does not support ``=``, ``;`` or ``,``
in plugin argument values.

Example:

.. code :: robotframework

    *** Settings ***
    Library    SeleniumLibrary    plugins=CryptoLibrary.Plugin


    *** Variables ***
    ${Admins-Password}=    crypt:fQ5Iqn/j2lN8rXwimyz0JXlYzD0gTsPRwb0YJ3YSvDchkvDpfwYDmhHxsZ2i7bIQDlsWKJVhBb+Dz4w=


    *** Test Cases ***
    Decrypt as Plugin
        Open Browser      http://www.keyword-driven.de
        Input Text        input_username    admin
        Input Password    input_password    ${Admins-Password}

|


It may happen that keywords changes.
i try not to do, but it can happen in major releases.
Feel free to make a pull Request to improve docs or write some tests for it.

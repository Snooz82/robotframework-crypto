# Copyright 2018-  René Rohner
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#    http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

import json
import re

from nacl.exceptions import CryptoError
from robot import result as result_model
from robot.api import logger
from robot.errors import DataError
from robot.libraries.BuiltIn import BuiltIn
from robot.running.context import EXECUTION_CONTEXTS
from robot.utils import escape

from CryptoLibrary.__main__ import Encrypter
from CryptoLibrary.utils import CryptoUtility, PrivateKeyError

__version__ = '1.0.0.dev0'

NEVER_MATCHING_PATTERN = re.compile(r'(?!)')
NAMED_RESULTS = (
    result_model.TestSuite,
    result_model.TestCase,
    result_model.Keyword,
    *((result_model.Group,) if hasattr(result_model, 'Group') else ()),  # RF >= 7.2
)
# A named argument 'name=value'. An escaped '\\=' is no separator.
NAMED_ARGUMENT = re.compile(r'(?P<name>[^=\\]+(?:\\.[^=\\]*)*=)(?P<value>.+)', re.DOTALL)
VARIABLE_REFERENCE = re.compile(r'\$\{[\w ]+\}')
# A complete cipher text: a SealedBox cipher has at least 48 bytes, i.e. 64 base64 characters.
# Stricter than CryptoUtility.CIPHER_PATTERN, so that e.g. a literal 'crypt:' is no cipher text.
CIPHER_TEXT = re.compile(r'crypt:[A-Za-z0-9+/]{64,}={0,2}')
ASSIGNMENT_MESSAGE = re.compile(r'(?P<var>[$@&]\{[\w ]+\})\s*=\s*(?P<value>.*)')


def main():
    Encrypter().main()


def _escaped_forms(secret: str) -> set[str]:
    """The secret as it appears in logs: plain, in ``repr()`` of lists/dicts and as JSON."""
    return {
        secret,
        escape(secret),  # decrypted keyword arguments (decrypt_on_use)
        repr(secret)[1:-1],
        json.dumps(secret)[1:-1],
        json.dumps(secret, ensure_ascii=False)[1:-1],
    }


class CryptoLibrary:
    """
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

    """

    ROBOT_LIBRARY_DOC_FORMAT = 'reST'
    ROBOT_LIBRARY_SCOPE = 'GLOBAL'
    ROBOT_LIBRARY_VERSION = __version__
    ROBOT_LISTENER_API_VERSION = 3

    def __init__(
        self,
        password: str | None = None,
        variable_decryption: bool = False,
        key_path: str | None = None,
        decrypt_on_use: bool = False,
    ):
        """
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
        """
        self.ROBOT_LIBRARY_LISTENER = self
        self.value_list = []
        self._secret_pattern_values = None
        self._secret_pattern = NEVER_MATCHING_PATTERN
        self.crypto = CryptoUtility(key_path)
        self.original_log_level = 'INFO'
        self._logging_suppressed = False
        self._reported_undecryptable = set()  # (label, cipher text) of reported failures
        self.disable_logging = False
        if password:
            self.crypto.password = password
        self.variable_decryption = variable_decryption
        self.decrypt_on_use = decrypt_on_use
        self.builtin = BuiltIn()
        self._decrypt_variables_on_late_import()

    def _decrypt_variables_on_late_import(self):
        """Decrypts variables when imported with ``Import Library`` while a keyword runs (#22).

        The listener decrypts in ``start_suite`` and ``start_test``. A library imported later,
        e.g. in a Suite Setup, misses the ``start_suite`` of its suite. Variables of the
        current suite (or test) scope are decrypted right away; arguments and other local
        variables of the importing keyword stay local. Errors are only reported, like errors
        of the listener, so that the import itself does not fail.
        """
        context = EXECUTION_CONTEXTS.current
        if not (self.variable_decryption and context and context.steps):
            return
        if context.test:
            set_scope_variable = self.builtin.set_test_variable
            scope = getattr(context.variables, '_test', None)  # RF internal, no public API
        else:
            set_scope_variable = self.builtin.set_suite_variable
            scope = getattr(context.variables, '_suite', None)
        try:
            self._decrypt_variable_in_scope(set_scope_variable, only_in=scope)
        except Exception as error:
            logger.error(
                f'CryptoLibrary could not decrypt variables when it was imported: '
                f'{type(error).__name__}: {error}'
            )

    def _add_secret(self, text) -> None:
        if text not in self.value_list:
            self.value_list.append(text)

    @property
    def secret_pattern(self) -> re.Pattern:
        """Pattern that matches every concealed value.

        It is only rebuilt when ``value_list`` changed. Empty values are ignored, because
        they would match everywhere, and longer values come first, so that a value that
        contains a shorter one is concealed completely.
        """
        values = tuple(self.value_list)
        if values != self._secret_pattern_values:
            secrets = sorted(
                {form for value in values for form in _escaped_forms(str(value)) if form},
                key=len,
                reverse=True,
            )
            self._secret_pattern = (
                re.compile('|'.join(re.escape(secret) for secret in secrets))
                if secrets
                else NEVER_MATCHING_PATTERN
            )
            self._secret_pattern_values = values
        return self._secret_pattern

    def conceal_text_in_logs(self, text):
        """This keyword conceals the password, passed as input, in the logs.
        Only ``***`` will be shown in the logs.

        Because CrytoLibrary is a global Library, this text will be hidden from the point
        where it is concealed until robot execution ends.
        Earlier appearances will be visible in the logs!"""
        logger.info('Conceal the text in the logs.')
        self._add_secret(text)

    def get_decrypted_text(self, cipher_text: str) -> str:
        """Decrypts cipher text and returns the plain text.

        Example:

        .. code :: robotframework

            ${plain_text}=    Get Decrypted Text    crypt:sZ2i7bIQDlsWKJVhBb+Dz4w=

        """
        if self.decrypt_on_use and cipher_text in self.value_list:
            # Already decrypted on use, e.g. by ``Run Keyword    Get Decrypted Text    ${X}``.
            return cipher_text
        logger.info('Decrypting text and return value.')
        plaintext = self.crypto.decrypt_text(cipher_text)
        self._add_secret(plaintext)
        return plaintext

    def suppress_logging(self, disable: bool = True):
        """Disables the logging of robot framework until ``Unsuppress Logging`` has been called."""
        if disable:
            if self._logging_suppressed:
                return  # Keep the level from before the first call.
            logger.info('disable logging...')
            self.original_log_level = self.builtin.set_log_level('NONE')
            self._logging_suppressed = True
        else:
            if not self._logging_suppressed:
                return  # Nothing to restore, keep the current level.
            self.builtin.set_log_level(self.original_log_level)
            self._logging_suppressed = False
            logger.info('enable logging...')
            logger.debug(f'Switching Loglevel from NONE to {self.original_log_level}.')

    def unsuppress_logging(self):
        """Enables the logging of robot framework and set it back to the original log level."""
        self.suppress_logging(False)

    def _start_test(self, test, result):
        self._decrypt_variable_in_scope(self.builtin.set_test_variable)
        self._conceal_result(result)

    def _start_suite(self, suite, result):
        self._decrypt_variable_in_scope(self.builtin.set_suite_variable)
        self._conceal_result(result)

    def _start_for_iteration(self, data, result):
        for variable in result.assign:
            if self._find_secret(self.builtin.get_variable_value(variable)):
                result.assign[variable] = '***'

    def _start_library_keyword(self, data, implementation, result):
        if self.decrypt_on_use and not isinstance(implementation.owner.instance, CryptoLibrary):
            data.args = self._decrypt_arguments(data.args, implementation.args)

    def _start_user_keyword(self, data, implementation, result):
        if self.decrypt_on_use:
            data.args = self._decrypt_arguments(data.args, implementation.args)

    def _decrypt_arguments(self, arguments, spec) -> tuple:
        """Decrypts arguments whose complete value is a cipher text (#28).

        An argument is a variable (``${name}``) or a literal cipher text, given positionally
        or as ``name=value`` if the keyword accepts that named argument. Anything else, e.g.
        a cipher text inside a longer value, is kept.
        """
        named = set(spec.positional_or_named) | set(spec.named_only)
        return tuple(
            self._argument_with_decrypted_value(argument, named, spec.var_named is not None)
            for argument in arguments
        )

    def _argument_with_decrypted_value(self, argument, named: set, any_name: bool):
        if not isinstance(argument, str):
            return argument
        candidates = [('', argument)]  # the whole argument first, e.g. 'crypt:...=='
        match = NAMED_ARGUMENT.fullmatch(argument)
        if match and (any_name or match.group('name')[:-1] in named):
            candidates.append((match.group('name'), match.group('value')))
        for name, text in candidates:
            value = self._raw_variable_value(text) if VARIABLE_REFERENCE.fullmatch(text) else text
            if isinstance(value, str) and CIPHER_TEXT.fullmatch(value):
                label = text if text.startswith('$') else 'with a literal cipher text'
                plain = self._decrypt_or_warn(value, f'Argument {label}')
                if plain is None:
                    return argument
                # Robot Framework resolves the arguments after this listener: escape the plain
                # text, so that it is never resolved or taken as a named argument (``a=b``).
                return name + escape(plain)
        return argument

    def _decrypt_or_warn(self, cipher_text: str, label: str) -> str | None:
        """Decrypts ``cipher_text``, or warns once per ``label`` and returns ``None``.

        The warning names ``label`` (e.g. the variable), never the value.
        """
        if (label, cipher_text) in self._reported_undecryptable:
            return None  # Already reported, e.g. at suite start (#23).
        try:
            plain = self.crypto.decrypt_text(cipher_text)
        except PrivateKeyError:
            raise  # The key cannot be loaded at all, e.g. a wrong password.
        except (CryptoError, ValueError, TypeError) as error:
            self._reported_undecryptable.add((label, cipher_text))
            logger.warn(
                f'{label} looks encrypted but could not be decrypted: '
                f'{type(error).__name__}: {error}'
            )
            return None
        self._add_secret(plain)
        return plain

    @staticmethod
    def _raw_variable_value(reference: str) -> object:
        """The value of ``${name}`` as it is stored, without resolving it again (#51)."""
        try:
            return EXECUTION_CONTEXTS.current.variables.current[reference]
        except (AttributeError, KeyError, DataError):
            return None

    def _end_keyword(self, data, result):
        self._conceal_result(result)

    def _end_body_item(self, data, result):
        """Control structures like WHILE, GROUP, IF and TRY (RF 7 listener API)."""
        self._conceal_result(result)

    def _end_test(self, test, result):
        self._conceal_result(result)

    def _end_suite(self, suite, result):
        self._conceal_result(result)

    def _conceal_result(self, result):
        """Conceals secrets in the parts of a result that are not log messages.

        Status messages, names, documentation, tags and metadata are written to output.xml
        and the console, but never pass the ``log_message`` listener.
        """
        if not self.value_list:
            return
        if result.message:
            result.message = self._conceal(result.message)
        # Control structures only have deprecated ``name``/``tags`` attributes that warn in RF 7.
        if not isinstance(result, NAMED_RESULTS):
            return
        args = getattr(result, 'args', None)
        if args:
            # Keywords run by other keywords, e.g. ``Run Keyword``, get decrypted arguments.
            result.args = tuple(self._conceal(a) if isinstance(a, str) else a for a in args)
        for attribute in ('name', 'doc'):
            value = getattr(result, attribute, None)
            if isinstance(value, str) and value:
                setattr(result, attribute, self._conceal(value))
        tags = getattr(result, 'tags', None)
        if tags:
            result.tags = [self._conceal(tag) for tag in tags]
        metadata = getattr(result, 'metadata', None)
        if metadata:
            for key, value in list(metadata.items()):
                metadata[key] = self._conceal(value)

    def _conceal(self, text: str) -> str:
        return self.secret_pattern.sub('***', text)

    def _decrypt_variable_in_scope(self, set_scope_variable, only_in=None):
        """Decrypts all visible variables, or only those that exist in ``only_in``."""
        if self.variable_decryption:
            variables = self.builtin.get_variables()
            for var in variables:
                if only_in is not None and var[2:-1] not in only_in:  # '${name}' -> 'name'
                    continue
                # Not get_variable_value(): it would resolve a value that is itself a variable
                # reference or an inline Python expression, e.g. a decrypted secret (#51).
                value = variables[var]
                if isinstance(value, str) and re.fullmatch(self.crypto.CIPHER_PATTERN, value):
                    plain = self._decrypt_or_warn(value, f'Variable {var}')
                    if plain is not None:
                        # BuiltIn's Set ... Variable resolves the value again: escape it, so
                        # that Robot Framework syntax in a secret is kept as it is (#51).
                        set_scope_variable(var, escape(plain))

    def _log_message(self, message):
        if self.value_list:
            # Only plain variable names are looked up. Message text can be untrusted (e.g. a
            # logged HTTP response) and Robot evaluates extended variable syntax as Python.
            assignment_match = ASSIGNMENT_MESSAGE.fullmatch(message.message)
            if assignment_match:
                variable_value = self.builtin.get_variable_value(assignment_match.group('var'))
                if self._find_secret(variable_value):
                    message.message = f'{assignment_match.group("var")} = "***"'
                    return
            message.message = self.secret_pattern.sub('***', message.message)

    def _find_secret(self, value):
        if not self.value_list:
            return None
        return bool(
            self.secret_pattern.search(repr(value)) or self.secret_pattern.search(str(value))
        )

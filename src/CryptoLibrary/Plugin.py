import re

from robot.api import logger
from robot.libraries.BuiltIn import BuiltIn
from robot.utils.robottypes import is_truthy
from SeleniumLibrary.base import LibraryComponent, keyword

from CryptoLibrary.utils import CryptoUtility


def _crypto_library():
    """The imported CryptoLibrary instance, ``None`` if there is none (or no execution).

    Also finds imports with an alias (``AS``). With several imports the first one is used.
    """
    from CryptoLibrary import CryptoLibrary  # noqa: PLC0415 - CryptoLibrary imports this module

    try:
        libraries = BuiltIn().get_library_instance(all=True)
    except AttributeError:  # RobotNotRunningError: not inside an execution
        return None
    instances = [lib for lib in libraries.values() if isinstance(lib, CryptoLibrary)]
    if len(instances) > 1:
        logger.warn(
            'CryptoLibrary is imported several times. The SeleniumLibrary plugin uses the first '
            'import; give key_path and password as plugin arguments to choose the keys.'
        )
    return instances[0] if instances else None


class Plugin(LibraryComponent):
    """SeleniumLibrary plugin that makes ``Input Password`` decrypt ``crypt:`` values.

    ``Library    SeleniumLibrary    plugins=CryptoLibrary.Plugin`` uses the password and
    ``key_path`` of the imported CryptoLibrary. Without a CryptoLibrary import, or to use other
    keys, give them as plugin arguments:
    ``plugins=CryptoLibrary.Plugin;key_path=<path>;password=<password>``.
    """

    def __init__(self, ctx, key_path=None, password=None):
        LibraryComponent.__init__(self, ctx)
        self._key_path = key_path
        self._password = password
        self._own_crypto = None

    @property
    def crypto(self) -> CryptoUtility:
        """The keys of the imported CryptoLibrary, or own keys from the plugin arguments."""
        return self._crypto_for(_crypto_library())

    @crypto.setter
    def crypto(self, crypto: CryptoUtility) -> None:
        self._own_crypto = crypto

    def _crypto_for(self, library) -> CryptoUtility:
        uses_own_keys = self._key_path or self._password or self._own_crypto
        if library is not None and not uses_own_keys:
            return library.crypto
        if self._own_crypto is None:
            self._own_crypto = CryptoUtility(self._key_path, password=self._password)
        return self._own_crypto

    @keyword
    def input_password(self, locator, password, clear=True):
        """Types the given password into the text field identified by ``locator``.

        *Arguments:*

          - ``locator``: The text field. See the `Locating elements` section for details
            about the locator syntax.
          - ``password``: The password. A value encrypted with CryptoLibrary is decrypted
            automatically; it needs the ``crypt:`` prefix.
          - ``clear``: Clear the text field before typing. See `Input Text`.

        Difference compared to `Input Text` is that this keyword does not
        log the given password on the INFO level. Notice that if you use
        the keyword like

        | Input Password | password_field | password |

        the password is shown as a normal keyword argument. A way to avoid
        that is using variables like

        | Input Password | password_field | ${PASSWORD} |

        Please notice that Robot Framework logs all arguments using
        the TRACE level and tests must not be executed using level below
        DEBUG if the password should not be logged in any format.

        The `clear` argument is new in SeleniumLibrary 4.0. Hiding password
        logging from Selenium logs is new in SeleniumLibrary 4.2.
        """
        self.info(f"Typing password into text field '{locator}'.")
        if isinstance(password, str) and re.fullmatch(CryptoUtility.CIPHER_PATTERN, password):
            library = _crypto_library()
            plaintext = self._crypto_for(library).decrypt_text(password)
            if library is not None:
                library.conceal_text_in_logs(plaintext)
        else:
            plaintext = password
        self._input_text_into_text_field(locator, plaintext, clear)

    def _input_text_into_text_field(self, locator, text, clear=True):
        element = self.find_element(locator)
        if is_truthy(clear):
            element.clear()
        previous_level = BuiltIn().set_log_level('NONE')
        try:
            element.send_keys(text)
        finally:
            BuiltIn().set_log_level(previous_level)

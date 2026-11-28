"""Replaces the browser for ``Input Password`` of the CryptoLibrary SeleniumLibrary plugin.

The plugin types into a fake text field, so no browser is needed.
"""

from robot.api import logger
from robot.api.deco import keyword, library
from robot.libraries.BuiltIn import BuiltIn

from CryptoLibrary.utils import CryptoUtility


class FakeElement:
    def __init__(self):
        self.typed = None

    def clear(self):
        self.typed = ''

    def send_keys(self, text):
        self.typed = text


@library(scope='SUITE')
class FakeTextField:
    def __init__(self):
        self._field = FakeElement()

    @keyword
    def use_fake_text_field(self):
        selenium = BuiltIn().get_library_instance('SeleniumLibrary')
        # SeleniumLibrary internals: the keyword is a bound method of the plugin instance.
        plugin = selenium.keywords['input_password'].__self__
        plugin.find_element = lambda locator: self._field

    @keyword
    def typed_text_should_be(self, expected: str):
        if self._field.typed != expected:
            raise AssertionError('The typed text is not the expected one.')

    @keyword
    def typed_text_should_be_plain_text_of(self, cipher_text: str, key_path: str, password: str):
        self.typed_text_should_be(CryptoUtility(key_path, password).decrypt_text(cipher_text))

    @keyword
    def log_typed_text(self):
        logger.info(f'Typed: {self._field.typed}')

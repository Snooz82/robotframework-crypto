import typing
from unittest.mock import MagicMock

import pytest

pytest.importorskip('SeleniumLibrary')

from CryptoLibrary import Plugin as plugin_module
from CryptoLibrary.utils import CryptoUtility


class FakeBuiltIn:
    levels: typing.ClassVar[list[str]] = []

    def set_log_level(self, level):
        previous = FakeBuiltIn.levels[-1] if FakeBuiltIn.levels else 'INFO'
        FakeBuiltIn.levels.append(level)
        return previous


@pytest.fixture
def plugin(monkeypatch, key_store_with_saved_password, key_path):
    FakeBuiltIn.levels = []
    monkeypatch.setattr(plugin_module, 'CryptoUtility', lambda: CryptoUtility(key_path))
    monkeypatch.setattr(plugin_module, 'BuiltIn', FakeBuiltIn)
    instance = plugin_module.Plugin(MagicMock())
    element = MagicMock()
    monkeypatch.setattr(instance, 'find_element', lambda locator: element)
    monkeypatch.setattr(instance, 'info', lambda message: None)
    return instance, element


def test_input_password_decrypts_cipher_text(plugin, key_store):
    instance, element = plugin
    instance.input_password('id:pwd', key_store.encrypt_text('my-password'))
    element.clear.assert_called_once()
    element.send_keys.assert_called_once_with('my-password')


def test_input_password_passes_plain_text_through(plugin):
    instance, element = plugin
    instance.input_password('id:pwd', 'plain-password')
    element.send_keys.assert_called_once_with('plain-password')


@pytest.mark.parametrize('clear', [False, 'False', 'no'])
def test_input_password_without_clear(plugin, clear):
    instance, element = plugin
    instance.input_password('id:pwd', 'plain', clear=clear)
    element.clear.assert_not_called()


def test_log_level_is_suppressed_while_typing_and_restored(plugin):
    instance, element = plugin
    element.send_keys.side_effect = lambda text: FakeBuiltIn.levels.append('typing')
    instance.input_password('id:pwd', 'plain')
    assert FakeBuiltIn.levels == ['NONE', 'typing', 'INFO']


def test_log_level_is_restored_when_typing_fails(plugin):
    instance, element = plugin
    element.send_keys.side_effect = RuntimeError('boom')
    with pytest.raises(RuntimeError):
        instance.input_password('id:pwd', 'plain')
    assert FakeBuiltIn.levels == ['NONE', 'INFO']


def test_plugin_is_loadable_by_selenium_library(monkeypatch, key_path):
    from SeleniumLibrary import SeleniumLibrary

    monkeypatch.setattr(plugin_module, 'CryptoUtility', lambda: CryptoUtility(key_path))

    library = SeleniumLibrary(plugins='CryptoLibrary.Plugin')
    keyword = library.keywords['input_password']
    assert isinstance(keyword.__self__, plugin_module.Plugin)

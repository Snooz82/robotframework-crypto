import typing
from unittest.mock import MagicMock

import pytest

pytest.importorskip('SeleniumLibrary')

from CryptoLibrary import Plugin as plugin_module


class FakeBuiltIn:
    levels: typing.ClassVar[list[str]] = []
    libraries: typing.ClassVar[dict] = {}

    def get_library_instance(self, name=None, all=False):  # noqa: A002 - BuiltIn signature
        assert all, 'the plugin must also find aliased imports'
        return dict(FakeBuiltIn.libraries)

    def set_log_level(self, level):
        previous = FakeBuiltIn.levels[-1] if FakeBuiltIn.levels else 'INFO'
        FakeBuiltIn.levels.append(level)
        return previous


def with_fake_element(monkeypatch, instance):
    element = MagicMock()
    monkeypatch.setattr(instance, 'find_element', lambda locator: element)
    monkeypatch.setattr(instance, 'info', lambda message: None)
    return instance, element


@pytest.fixture(autouse=True)
def fake_builtin(monkeypatch):
    FakeBuiltIn.levels = []
    FakeBuiltIn.libraries = {}
    monkeypatch.setattr(plugin_module, 'BuiltIn', FakeBuiltIn)


@pytest.fixture
def plugin(monkeypatch, key_store_with_saved_password, key_path):
    return with_fake_element(monkeypatch, plugin_module.Plugin(MagicMock(), key_path=key_path))


@pytest.fixture
def crypto_library(monkeypatch, key_store_with_saved_password, key_path):
    """A CryptoLibrary import (with alias) that the plugin finds."""
    from CryptoLibrary import CryptoLibrary

    library = CryptoLibrary(key_path=key_path)
    FakeBuiltIn.libraries = {'Unrelated': object(), 'Crypto': library}
    return library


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

    library = SeleniumLibrary(plugins=f'CryptoLibrary.Plugin;key_path={key_path}')
    keyword = library.keywords['input_password']
    assert isinstance(keyword.__self__, plugin_module.Plugin)


def test_plugin_without_arguments_uses_imported_crypto_library(
    monkeypatch, crypto_library, key_store
):
    instance, element = with_fake_element(monkeypatch, plugin_module.Plugin(MagicMock()))
    instance.input_password('id:pwd', key_store.encrypt_text('from library'))
    element.send_keys.assert_called_once_with('from library')
    assert instance.crypto is crypto_library.crypto


def test_decrypted_password_is_concealed_once(monkeypatch, crypto_library, key_store):
    instance, _ = with_fake_element(monkeypatch, plugin_module.Plugin(MagicMock()))
    cipher = key_store.encrypt_text('typed twice')
    instance.input_password('id:pwd', cipher)
    instance.input_password('id:pwd', cipher)
    assert crypto_library.value_list == ['typed twice']


def test_several_crypto_library_imports_warn_and_use_the_first(
    monkeypatch, crypto_library, key_path, tmp_path
):
    from CryptoLibrary import CryptoLibrary

    warnings = []
    monkeypatch.setattr(plugin_module.logger, 'warn', warnings.append)
    other = CryptoLibrary(key_path=str(tmp_path / 'other'))
    FakeBuiltIn.libraries = {'Crypto': crypto_library, 'Other': other}
    assert plugin_module.Plugin(MagicMock()).crypto is crypto_library.crypto
    assert len(warnings) == 1


def test_plugin_arguments_take_precedence_over_crypto_library(crypto_library, tmp_path):
    instance = plugin_module.Plugin(MagicMock(), key_path=str(tmp_path / 'own'))
    assert instance.crypto is not crypto_library.crypto


def test_crypto_attribute_can_still_be_set(key_store):
    instance = plugin_module.Plugin(MagicMock())
    instance.crypto = key_store
    assert instance.crypto is key_store


def test_plugin_outside_robot_without_arguments_uses_default_key_path(monkeypatch):
    def not_running(*args, **kwargs):
        raise AttributeError('Cannot access execution context')  # like RobotNotRunningError

    monkeypatch.setattr(FakeBuiltIn, 'get_library_instance', not_running)
    created = []
    monkeypatch.setattr(
        plugin_module, 'CryptoUtility', lambda *args, **kwargs: created.append((args, kwargs))
    )
    plugin_module.Plugin(MagicMock()).crypto  # noqa: B018
    assert created == [((None,), {'password': None})]

"""Tests for the CryptoLibrary keywords and its log masking listener.

The tests execute real Robot Framework suites in-process and search the complete
``output.xml`` for the plain text. That is the strongest leak check we can do, because
the log and report are generated from that file.
"""

from __future__ import annotations

import inspect
import io
import textwrap
from dataclasses import dataclass
from pathlib import Path

import pytest
import robot
from robot.api import ExecutionResult
from robot.version import VERSION as ROBOT_VERSION

SECRET = 'Pl41n-S3cr3t-Value'
RF_VERSION = tuple(int(part) for part in ROBOT_VERSION.split('.')[:2])
OTHER_SECRET = 'An0ther-H1dden-Value'


@dataclass
class RobotRun:
    rc: int
    output: str
    console: str
    result: object

    def assert_no_leak(self, *secrets: str) -> None:
        for secret in secrets or (SECRET,):
            assert secret not in self.output, f'{secret!r} leaked into output.xml'

    def messages(self) -> list[str]:
        messages: list[str] = []

        def collect(item) -> None:
            for child in getattr(item, 'body', ()):
                if getattr(child, 'type', None) == 'MESSAGE':
                    messages.append(child.message)
                else:
                    collect(child)
            for name in ('setup', 'teardown'):
                fixture = getattr(item, name, None)
                if fixture:
                    collect(fixture)

        for test in self.result.suite.all_tests:
            collect(test)
        return messages

    def test_message(self) -> str:
        """Status message of the first (usually only) test."""
        return next(iter(self.result.suite.all_tests)).message

    def test_status(self, name: str) -> str:
        return next(t for t in self.result.suite.all_tests if t.name == name).status


@pytest.fixture
def robot_env(key_store, key_path, password, tmp_path):
    """Returns a runner for suite source text with access to an encrypted ``${CIPHER}``."""
    variables = {
        'KEY_PATH': key_path,
        'PASSWORD': password,
        'CIPHER': key_store.encrypt_text(SECRET),
        'OTHER_CIPHER': key_store.encrypt_text(OTHER_SECRET),
    }

    def run(source: str, loglevel: str = 'INFO', **options) -> RobotRun:
        suite = tmp_path / 'suite.robot'
        suite.write_text(textwrap.dedent(source), encoding='utf-8')
        output = tmp_path / 'output.xml'
        stdout = io.StringIO()
        rc = robot.run(
            str(suite),
            output=str(output),
            log='NONE',
            report='NONE',
            loglevel=loglevel,
            variable=[f'{name}:{value}' for name, value in variables.items()],
            stdout=stdout,
            stderr=stdout,
            **options,
        )
        return RobotRun(
            rc=rc,
            output=output.read_text(encoding='utf-8'),
            console=stdout.getvalue(),
            result=ExecutionResult(str(output)),
        )

    return run


LIBRARY = 'Library    CryptoLibrary    ${PASSWORD}    key_path=${KEY_PATH}'


def test_get_decrypted_text_returns_plain_text(robot_env):
    run = robot_env(f"""
        *** Settings ***
        {LIBRARY}

        *** Test Cases ***
        Decrypt
            ${{plain}}    Get Decrypted Text    ${{CIPHER}}
            Should Be Equal    ${{plain}}    {SECRET[:5]}${{EMPTY}}{SECRET[5:]}
        """)
    assert run.rc == 0, run.console
    run.assert_no_leak()


@pytest.mark.parametrize('loglevel', ['INFO', 'DEBUG', 'TRACE'])
def test_decrypted_values_are_masked_in_logs(robot_env, loglevel):
    run = robot_env(
        f"""
        *** Settings ***
        {LIBRARY}
        Library    Collections

        *** Test Cases ***
        Mask Everything
            ${{plain}}    Get Decrypted Text    ${{CIPHER}}
            ${{copy}}    Set Variable    ${{plain}}
            Log    before ${{plain}} after
            Log Many    ${{plain}}    ${{copy}}
            @{{list}}    Create List    ${{plain}}    public
            &{{dict}}    Create Dictionary    key=${{plain}}
            Log    ${{list}}
            Log    ${{dict}}
            ${{upper}}    Evaluate    $plain + '-suffix'
            Set Test Variable    ${{TEST_SECRET}}    ${{plain}}
            Log Variables
        """,
        loglevel=loglevel,
    )
    assert run.rc == 0, run.console
    run.assert_no_leak()
    messages = run.messages()
    assert 'before *** after' in messages
    assert '${plain} = "***"' in messages
    assert '${copy} = "***"' in messages
    assert '@{list} = "***"' in messages
    assert '&{dict} = "***"' in messages


def test_unrelated_messages_are_not_changed(robot_env):
    run = robot_env(f"""
        *** Settings ***
        {LIBRARY}

        *** Test Cases ***
        Public
            ${{plain}}    Get Decrypted Text    ${{CIPHER}}
            ${{public}}    Set Variable    nothing to hide
            Log    nothing to hide here
        """)
    assert run.rc == 0, run.console
    messages = run.messages()
    assert '${public} = nothing to hide' in messages
    assert 'nothing to hide here' in messages


def test_masking_is_global_across_tests_and_suites(robot_env):
    run = robot_env(f"""
        *** Settings ***
        {LIBRARY}

        *** Test Cases ***
        Decrypt
            ${{plain}}    Get Decrypted Text    ${{CIPHER}}
            Set Suite Variable    ${{SUITE_SECRET}}    ${{plain}}

        Use Later
            Log    later: ${{SUITE_SECRET}}
        """)
    assert run.rc == 0, run.console
    run.assert_no_leak()
    assert 'later: ***' in run.messages()


def test_multiple_secrets_are_masked(robot_env):
    run = robot_env(f"""
        *** Settings ***
        {LIBRARY}

        *** Test Cases ***
        Two Secrets
            ${{one}}    Get Decrypted Text    ${{CIPHER}}
            ${{two}}    Get Decrypted Text    ${{OTHER_CIPHER}}
            Log    ${{one}} and ${{two}}
        """)
    assert run.rc == 0, run.console
    run.assert_no_leak(SECRET, OTHER_SECRET)
    assert '*** and ***' in run.messages()


def test_secret_with_regex_characters_is_masked(robot_env, key_store):
    tricky = 'a.b*c+(d)[e]$^|\\'
    run = robot_env(f"""
        *** Settings ***
        {LIBRARY}

        *** Test Cases ***
        Regex
            ${{plain}}    Get Decrypted Text    {key_store.encrypt_text(tricky)}
            Log    x${{plain}}x
            Log    a-b-c
        """)
    assert run.rc == 0, run.console
    assert 'x***x' in run.messages()
    assert 'a-b-c' in run.messages()


def test_for_loop_variables_are_masked(robot_env):
    run = robot_env(f"""
        *** Settings ***
        {LIBRARY}

        *** Test Cases ***
        Loops
            ${{plain}}    Get Decrypted Text    ${{CIPHER}}
            @{{list}}    Create List    ${{plain}}    public
            FOR    ${{item}}    IN    @{{list}}
                Log    ${{item}}
            END
            FOR    ${{a}}    ${{b}}    IN ZIP    ${{list}}    ${{list}}
                Should Be Equal    ${{a}}    ${{b}}
            END
            FOR    ${{index}}    ${{item}}    IN ENUMERATE    @{{list}}
                Log    ${{index}}
            END
        """)
    assert run.rc == 0, run.console
    run.assert_no_leak()


def test_conceal_text_in_logs(robot_env):
    run = robot_env(f"""
        *** Settings ***
        {LIBRARY}

        *** Test Cases ***
        Conceal
            Conceal Text In Logs    {SECRET}
            Log    value: {SECRET}
            ${{assigned}}    Set Variable    {SECRET}
        """)
    assert run.rc == 0, run.console
    messages = run.messages()
    assert 'value: ***' in messages
    assert '${assigned} = "***"' in messages


def test_conceal_text_in_logs_does_not_hide_earlier_messages(robot_env):
    run = robot_env(f"""
        *** Settings ***
        {LIBRARY}

        *** Test Cases ***
        Conceal Late
            Log    early: {SECRET}
            Conceal Text In Logs    {SECRET}
            Log    late: {SECRET}
        """)
    messages = run.messages()
    assert f'early: {SECRET}' in messages
    assert 'late: ***' in messages


def test_suppress_and_unsuppress_logging(robot_env):
    run = robot_env(f"""
        *** Settings ***
        {LIBRARY}

        *** Test Cases ***
        Suppress
            Suppress Logging
            Log    hidden message
            Unsuppress Logging
            Log    visible again
        """)
    assert run.rc == 0, run.console
    messages = run.messages()
    assert 'hidden message' not in messages
    assert 'visible again' in messages


def test_unsuppress_logging_restores_previous_log_level(robot_env):
    run = robot_env(
        f"""
        *** Settings ***
        {LIBRARY}

        *** Test Cases ***
        Restore Level
            Suppress Logging
            Unsuppress Logging
            Log    debug message    DEBUG
        """,
        loglevel='DEBUG',
    )
    assert run.rc == 0, run.console
    assert 'debug message' in run.messages()


def test_variable_decryption_decrypts_suite_and_test_variables(robot_env):
    run = robot_env(
        """
        *** Settings ***
        Library    CryptoLibrary    ${PASSWORD}    variable_decryption=True    key_path=${KEY_PATH}

        *** Variables ***
        ${PUBLIC}    not encrypted

        *** Test Cases ***
        Auto Decrypt
            Should Not Start With    ${CIPHER}    crypt:
            Should Be Equal    ${PUBLIC}    not encrypted
            Log    auto: ${CIPHER}
        """
    )
    assert run.rc == 0, run.console
    run.assert_no_leak()
    assert 'auto: ***' in run.messages()


def test_variable_decryption_is_disabled_by_default(robot_env):
    run = robot_env(f"""
        *** Settings ***
        {LIBRARY}

        *** Test Cases ***
        No Auto Decrypt
            Should Start With    ${{CIPHER}}    crypt:
        """)
    assert run.rc == 0, run.console


def test_decrypting_with_wrong_password_fails(robot_env):
    run = robot_env("""
        *** Settings ***
        Library    CryptoLibrary    wrong-password    key_path=${KEY_PATH}

        *** Test Cases ***
        Wrong Password
            Get Decrypted Text    ${CIPHER}
        """)
    assert run.rc == 1
    assert run.test_status('Wrong Password') == 'FAIL'
    run.assert_no_leak()


def test_library_uses_saved_password_hash(robot_env, key_store_with_saved_password):
    run = robot_env("""
        *** Settings ***
        Library    CryptoLibrary    key_path=${KEY_PATH}

        *** Test Cases ***
        Saved Password
            ${plain}    Get Decrypted Text    ${CIPHER}
            Should Not Be Empty    ${plain}
        """)
    assert run.rc == 0, run.console


def test_library_metadata():
    from CryptoLibrary import CryptoLibrary, __version__

    assert CryptoLibrary.ROBOT_LIBRARY_SCOPE == 'GLOBAL'
    assert __version__ == CryptoLibrary.ROBOT_LIBRARY_VERSION
    assert CryptoLibrary.ROBOT_LISTENER_API_VERSION == 3


def test_libdoc_generation(tmp_path):
    from robot.libdoc import libdoc

    output = tmp_path / 'CryptoLibrary.json'
    libdoc('CryptoLibrary', str(output), format='JSON')
    content = output.read_text(encoding='utf-8')
    for keyword in (
        'Get Decrypted Text',
        'Conceal Text In Logs',
        'Suppress Logging',
        'Unsuppress Logging',
    ):
        assert keyword in content


def test_keywords_are_exposed_without_listener_methods(key_path):
    from CryptoLibrary import CryptoLibrary

    library = CryptoLibrary(key_path=key_path)
    public = {name for name in dir(library) if not name.startswith('_')}
    assert {
        'conceal_text_in_logs',
        'get_decrypted_text',
        'suppress_logging',
        'unsuppress_logging',
    } <= public
    assert library.ROBOT_LIBRARY_LISTENER is library


def test_main_starts_encrypter(monkeypatch):
    import CryptoLibrary

    called = []
    monkeypatch.setattr(CryptoLibrary.Encrypter, 'main', lambda self: called.append(True))
    CryptoLibrary.main()
    assert called == [True]


def test_readme_matches_library_docstring():
    """README.rst is generated from the library docstring and must not drift apart."""
    from CryptoLibrary import CryptoLibrary

    readme = Path(__file__).parents[1] / 'README.rst'
    if not readme.exists():
        pytest.skip('README.rst is not available (installed package)')
    expected = inspect.cleandoc(CryptoLibrary.__doc__)
    expected = expected.replace('\\', '\\\\').replace('\\\\*', '\\*')
    assert readme.read_text(encoding='utf-8').strip() == expected.strip()


class TestFailureMessagesAreMasked:
    """Status messages of failing keywords, tests and suites must not reveal secrets (#18)."""

    def test_failing_assertion(self, robot_env):
        run = robot_env(f"""
            *** Settings ***
            {LIBRARY}

            *** Test Cases ***
            Compare
                ${{plain}}    Get Decrypted Text    ${{CIPHER}}
                Should Be Equal    ${{plain}}    other
            """)
        assert run.rc == 1
        run.assert_no_leak()
        assert run.test_message() == '*** != other'

    def test_fail_message(self, robot_env):
        run = robot_env(f"""
            *** Settings ***
            {LIBRARY}

            *** Test Cases ***
            Fail With Secret
                ${{plain}}    Get Decrypted Text    ${{CIPHER}}
                Fail    message with ${{plain}} inside
            """)
        assert run.rc == 1
        run.assert_no_leak()
        assert run.test_message() == 'message with *** inside'

    def test_failure_in_user_keyword_and_teardown(self, robot_env):
        run = robot_env(f"""
            *** Settings ***
            {LIBRARY}

            *** Test Cases ***
            Nested
                ${{plain}}    Get Decrypted Text    ${{CIPHER}}
                Set Test Variable    ${{SECRET}}    ${{plain}}
                My Keyword    ${{plain}}
                [Teardown]    Fail    teardown ${{SECRET}}

            *** Keywords ***
            My Keyword
                [Arguments]    ${{value}}
                Should Be Empty    ${{value}}
            """)
        assert run.rc == 1
        run.assert_no_leak()

    def test_suite_setup_failure(self, robot_env):
        run = robot_env(f"""
            *** Settings ***
            {LIBRARY}
            Suite Setup    Decrypt And Fail

            *** Test Cases ***
            Not Run
                No Operation

            *** Keywords ***
            Decrypt And Fail
                ${{plain}}    Get Decrypted Text    ${{CIPHER}}
                Fail    setup ${{plain}}
            """)
        assert run.rc == 1
        run.assert_no_leak()

    def test_expected_error_is_still_matched(self, robot_env):
        run = robot_env(f"""
            *** Settings ***
            {LIBRARY}

            *** Test Cases ***
            Expect Error
                ${{plain}}    Get Decrypted Text    ${{CIPHER}}
                Run Keyword And Expect Error    * != other    Should Be Equal    ${{plain}}    other
            """)
        assert run.rc == 0, run.console
        run.assert_no_leak()

    def test_console_output(self, robot_env):
        run = robot_env(f"""
            *** Settings ***
            {LIBRARY}

            *** Test Cases ***
            Console
                ${{plain}}    Get Decrypted Text    ${{CIPHER}}
                Should Be Equal    ${{plain}}    other
            """)
        assert run.rc == 1
        assert SECRET not in run.console
        assert '*** != other' in run.console


class TestSecretPattern:
    def test_empty_concealed_text_does_not_break_masking(self, robot_env):
        run = robot_env(f"""
            *** Settings ***
            {LIBRARY}

            *** Test Cases ***
            Empty
                Conceal Text In Logs    ${{EMPTY}}
                ${{plain}}    Get Decrypted Text    ${{CIPHER}}
                Log    public text
                Log    secret: ${{plain}}
            """)
        assert run.rc == 0, run.console
        run.assert_no_leak()
        messages = run.messages()
        assert 'public text' in messages
        assert 'secret: ***' in messages

    def test_empty_decrypted_value_does_not_break_masking(self, robot_env, key_store):
        run = robot_env(f"""
            *** Settings ***
            {LIBRARY}

            *** Test Cases ***
            Empty Secret
                ${{empty}}    Get Decrypted Text    {key_store.encrypt_text('')}
                Should Be Empty    ${{empty}}
                Log    public text
            """)
        assert run.rc == 0, run.console
        assert 'public text' in run.messages()

    def test_longer_secret_is_masked_completely_when_it_contains_a_shorter_one(
        self, robot_env, key_store
    ):
        run = robot_env(f"""
            *** Settings ***
            {LIBRARY}

            *** Test Cases ***
            Overlapping
                ${{short}}    Get Decrypted Text    {key_store.encrypt_text('Pl41n')}
                ${{long}}    Get Decrypted Text    ${{CIPHER}}
                Log    long: ${{long}}
            """)
        assert run.rc == 0, run.console
        assert 'long: ***' in run.messages()

    def test_pattern_is_not_recompiled_for_every_message(self, key_path, monkeypatch):
        import re

        from CryptoLibrary import CryptoLibrary

        library = CryptoLibrary(key_path=key_path)
        library.conceal_text_in_logs('one')
        compiled = []
        original_compile = re.compile

        def counting_compile(pattern, *args, **kwargs):
            compiled.append(pattern)
            return original_compile(pattern, *args, **kwargs)

        monkeypatch.setattr(re, 'compile', counting_compile)
        for _ in range(100):
            assert library.secret_pattern.search('one')
        assert len(compiled) <= 1
        library.conceal_text_in_logs('two')
        assert library.secret_pattern.search('two')
        assert len(compiled) <= 2

    def test_value_list_stays_a_public_list(self, key_path):
        from CryptoLibrary import CryptoLibrary

        library = CryptoLibrary(key_path=key_path)
        library.conceal_text_in_logs('one')
        library.value_list.append('appended directly')
        assert library.secret_pattern.search('appended directly')


class TestErrorMessagesInRobot:
    def test_wrong_password_is_reported(self, robot_env):
        run = robot_env("""
            *** Settings ***
            Library    CryptoLibrary    wrong-password    key_path=${KEY_PATH}

            *** Test Cases ***
            Wrong Password
                Get Decrypted Text    ${CIPHER}
            """)
        assert run.rc == 1
        message = run.test_message()
        assert message.startswith('WrongPasswordError: ')
        assert 'Wrong password' in message

    def test_wrong_password_with_variable_decryption_is_reported(self, robot_env):
        run = robot_env("""
            *** Settings ***
            Library    CryptoLibrary    wrong-password    variable_decryption=True    key_path=${KEY_PATH}

            *** Test Cases ***
            Wrong Password
                Log    ${CIPHER}
            """)
        assert 'Wrong password' in run.output

    def test_missing_key_file_is_reported(self, robot_env, tmp_path):
        run = robot_env(f"""
            *** Settings ***
            Library    CryptoLibrary    ${{PASSWORD}}    key_path={(tmp_path / 'empty').as_posix()}

            *** Test Cases ***
            Missing Key
                Get Decrypted Text    ${{CIPHER}}
            """)
        assert run.rc == 1
        message = run.test_message()
        assert 'does not exist' in message
        assert 'key_path' in message


class TestLoggedTextIsNeverEvaluated:
    """Log messages may contain untrusted text, e.g. an HTTP response body."""

    @pytest.mark.parametrize(
        'payload',
        [
            "\\${{OUTPUT_DIR.__class__(__import__('pathlib').Path(r'{marker}').touch())}} = 1",
            "\\${{OUTPUT_DIR.__class__(__import__('pathlib').Path(r'{marker}').touch())}}[0] = 1",
            "\\@{{OUTPUT_DIR.__class__(__import__('pathlib').Path(r'{marker}').touch())}} = 1",
            "\\&{{OUTPUT_DIR.__class__(__import__('pathlib').Path(r'{marker}').touch())}} = 1",
        ],
    )
    def test_extended_variable_syntax_in_log_message_is_not_executed(
        self, robot_env, tmp_path, payload
    ):
        marker = tmp_path / 'executed'
        # Forward slashes: backslashes would be escapes in Robot Framework data on Windows.
        untrusted = payload.format(marker=marker.as_posix())
        run = robot_env(f"""
            *** Settings ***
            {LIBRARY}

            *** Test Cases ***
            Untrusted Text
                ${{plain}}    Get Decrypted Text    ${{CIPHER}}
                ${{untrusted}}    Set Variable    {untrusted}
                Log    ${{untrusted}}
            """)
        assert run.rc == 0, run.console
        assert not marker.exists(), 'Logged text was evaluated as Python code'

    def test_assignments_are_still_concealed(self, robot_env):
        run = robot_env(f"""
            *** Settings ***
            {LIBRARY}

            *** Test Cases ***
            Assign
                ${{plain}}    Get Decrypted Text    ${{CIPHER}}
                ${{with space}}    Set Variable    ${{plain}}
                VAR    ${{via_var}}    ${{plain}}
                ${{über}}    Set Variable    ${{plain}}
            """)
        assert run.rc == 0, run.console
        run.assert_no_leak()
        messages = run.messages()
        assert '${with space} = "***"' in messages
        assert '${über} = "***"' in messages


NAMES_ARE_WRITTEN_BEFORE_LISTENERS = pytest.mark.xfail(
    reason=(
        'Known limitation: Robot Framework writes test and GROUP names to output.xml and the '
        'console before library listeners are called, so they cannot be concealed.'
    ),
    strict=True,
)


class TestNamesDocsAndTagsAreMasked:
    def test_doc_and_tags_with_variable_decryption(self, robot_env):
        run = robot_env("""
            *** Settings ***
            Library    CryptoLibrary    ${PASSWORD}    variable_decryption=True    key_path=${KEY_PATH}

            *** Test Cases ***
            Login
                [Documentation]    uses ${CIPHER}
                [Tags]    t-${CIPHER}
                No Operation
            """)
        assert run.rc == 0, run.console
        run.assert_no_leak()
        test = next(iter(run.result.suite.all_tests))
        assert test.doc == 'uses ***'
        assert list(test.tags) == ['t-***']

    @NAMES_ARE_WRITTEN_BEFORE_LISTENERS
    def test_test_name_with_variable_decryption(self, robot_env):
        run = robot_env("""
            *** Settings ***
            Library    CryptoLibrary    ${PASSWORD}    variable_decryption=True    key_path=${KEY_PATH}

            *** Test Cases ***
            Login ${CIPHER}
                No Operation
            """)
        run.assert_no_leak()

    def test_set_documentation_tags_and_metadata(self, robot_env):
        run = robot_env(f"""
            *** Settings ***
            {LIBRARY}

            *** Test Cases ***
            Set Things
                ${{plain}}    Get Decrypted Text    ${{CIPHER}}
                Set Test Documentation    doc ${{plain}}
                Set Tags    tag-${{plain}}
                Set Suite Metadata    key    meta ${{plain}}
                Set Suite Documentation    suite doc ${{plain}}
            """)
        assert run.rc == 0, run.console
        run.assert_no_leak()
        assert SECRET not in run.console
        suite = run.result.suite
        assert suite.doc == 'suite doc ***'
        assert suite.metadata['key'] == 'meta ***'
        test = next(iter(suite.all_tests))
        assert test.doc == 'doc ***'
        assert 'tag-***' in test.tags

    @NAMES_ARE_WRITTEN_BEFORE_LISTENERS
    @pytest.mark.skipif(RF_VERSION < (7, 2), reason='GROUP is new in RF 7.2')
    def test_group_name(self, robot_env):
        run = robot_env(f"""
            *** Settings ***
            {LIBRARY}

            *** Test Cases ***
            Group
                ${{plain}}    Get Decrypted Text    ${{CIPHER}}
                GROUP    group ${{plain}}
                    No Operation
                END
            """)
        run.assert_no_leak()

    def test_while_limit_message(self, robot_env):
        run = robot_env(f"""
            *** Settings ***
            {LIBRARY}

            *** Test Cases ***
            While Limit
                ${{plain}}    Get Decrypted Text    ${{CIPHER}}
                WHILE    True    limit=2    on_limit_message=limit ${{plain}}
                    No Operation
                END
            """)
        assert run.rc == 1
        run.assert_no_leak()
        assert SECRET not in run.console


def test_control_structures_do_not_break_the_listener(robot_env):
    """Deprecated attributes of control structure results must not be read (warnings)."""
    run = robot_env(f"""
        *** Settings ***
        {LIBRARY}

        *** Test Cases ***
        Control Structures
            ${{plain}}    Get Decrypted Text    ${{CIPHER}}
            TRY
                Should Be Equal    ${{plain}}    other
            EXCEPT    AS    ${{error}}
                Log    caught
            END
            IF    True    No Operation
            FOR    ${{i}}    IN RANGE    1
                No Operation
            END
        """)
    assert run.rc == 0, run.console
    assert 'Calling method' not in run.output
    assert 'Calling method' not in run.console


class TestEscapedSecrets:
    @pytest.mark.parametrize(
        'secret',
        [
            'back\\slash-S3cr3t',
            'it\'s "quoted" S3cr3t',
            'line\nbreak-S3cr3t',
            'tab\tS3cr3t',
            'ümläut-S3cr3t',
        ],
        ids=['backslash', 'quotes', 'newline', 'tab', 'unicode'],
    )
    @pytest.mark.parametrize('loglevel', ['INFO', 'TRACE'])
    def test_escaped_forms_are_masked(self, robot_env, key_store, secret, loglevel):
        import json

        run = robot_env(
            f"""
            *** Settings ***
            {LIBRARY}

            *** Test Cases ***
            Escaped
                ${{plain}}    Get Decrypted Text    {key_store.encrypt_text(secret)}
                @{{list}}    Create List    ${{plain}}
                &{{dict}}    Create Dictionary    key=${{plain}}
                Log    ${{list}}
                Log    ${{dict}}
                ${{json}}    Evaluate    json.dumps($dict)    modules=json
                Log    ${{json}}
                ${{copy}}    Set Variable    ${{plain}}
            """,
            loglevel=loglevel,
        )
        assert run.rc == 0, run.console
        for form in {secret, repr(secret)[1:-1], json.dumps(secret)[1:-1]}:
            for xml_form in {form, form.replace('&', '&amp;').replace('"', '&quot;')}:
                assert xml_form not in run.output, f'{xml_form!r} leaked'


class TestVariableDecryptionRobustness:
    def test_invalid_cipher_does_not_stop_other_variables(self, robot_env):
        run = robot_env("""
            *** Settings ***
            Library    CryptoLibrary    ${PASSWORD}    variable_decryption=True    key_path=${KEY_PATH}

            *** Variables ***
            ${AAA_NOTE}    crypt:this-is-not-a-cipher
            ${ZZZ_NOTE}    crypt:dGhpcyBpcyBub3QgYSBjaXBoZXI=

            *** Test Cases ***
            Decrypt The Valid Ones
                Should Not Start With    ${CIPHER}    crypt:
                Should Be Equal    ${AAA_NOTE}    crypt:this-is-not-a-cipher
            """)
        assert run.rc == 0, run.console
        run.assert_no_leak()
        assert 'Calling method' not in run.output
        assert 'AAA_NOTE' in run.output
        assert 'could not be decrypted' in run.output

    def test_wrong_password_is_reported_once_per_scope(self, robot_env):
        run = robot_env("""
            *** Settings ***
            Library    CryptoLibrary    wrong    variable_decryption=True    key_path=${KEY_PATH}

            *** Variables ***
            ${SECOND}    ${CIPHER}

            *** Test Cases ***
            Wrong Password
                No Operation
            """)
        assert run.output.count('Wrong password') <= 2


def test_unsuppress_logging_without_suppress_keeps_log_level(robot_env):
    run = robot_env(
        f"""
        *** Settings ***
        {LIBRARY}

        *** Test Cases ***
        Unsuppress Only
            Unsuppress Logging
            Log    info message
            Log    warn message    WARN
        """,
        loglevel='WARN',
    )
    assert run.rc == 0, run.console
    messages = run.messages()
    assert 'info message' not in messages
    assert 'warn message' in messages


def test_suppress_logging_twice_restores_original_level(robot_env):
    run = robot_env(f"""
        *** Settings ***
        {LIBRARY}

        *** Test Cases ***
        Suppress Twice
            Suppress Logging
            Suppress Logging
            Unsuppress Logging
            Log    visible again
        """)
    assert run.rc == 0, run.console
    assert 'visible again' in run.messages()


class TestDecryptOnUse:
    """GitHub #28: ``decrypt_on_use=True`` decrypts complete argument values only."""

    ON_USE = (
        'Library    CryptoLibrary    ${PASSWORD}    decrypt_on_use=True    key_path=${KEY_PATH}'
    )

    def test_literal_and_named_cipher_arguments(self, robot_env, key_store):
        literal = key_store.encrypt_text(SECRET)
        run = robot_env(f"""
            *** Settings ***
            {self.ON_USE}

            *** Test Cases ***
            Literal And Named
                ${{decrypted}}    Set Variable    {literal}
                Should Be True    $decrypted.startswith('crypt:') is False
                Check    value=${{CIPHER}}
                Check    value={literal}

            *** Keywords ***
            Check
                [Arguments]    ${{value}}
                Should Not Start With    ${{value}}    crypt:
            """)
        assert run.rc == 0, run.console
        run.assert_no_leak()

    def test_variables_stay_encrypted(self, robot_env):
        run = robot_env(f"""
            *** Settings ***
            {self.ON_USE}

            *** Test Cases ***
            Stay Encrypted
                Should Be True    $CIPHER.startswith('crypt:')
                Should Be True    '${{CIPHER}}'.startswith('crypt:')
            """)
        assert run.rc == 0, run.console

    def test_undecryptable_argument_is_kept_and_reported_once(self, robot_env):
        run = robot_env(f"""
            *** Settings ***
            {self.ON_USE}

            *** Variables ***
            ${{BROKEN}}    crypt:{'A' * 80}

            *** Test Cases ***
            Broken
                Should Start With    ${{BROKEN}}    crypt:
                Should Start With    ${{BROKEN}}    crypt:
            """)
        assert run.rc == 0, run.console
        warnings = [m.message for m in run.result.errors.messages if 'looks encrypted' in m.message]
        assert len(warnings) == 1, warnings
        assert warnings[0].startswith('Argument ${BROKEN} looks encrypted')

    def test_undefined_variable_is_left_to_robot_framework(self, robot_env):
        run = robot_env(f"""
            *** Settings ***
            {self.ON_USE}

            *** Test Cases ***
            Undefined
                Log    ${{UNDEFINED}}
            """)
        assert run.test_message() == "Variable '${UNDEFINED}' not found."
        assert 'Calling method' not in run.output

    def test_wrong_password_is_reported(self, robot_env):
        run = robot_env("""
            *** Settings ***
            Library    CryptoLibrary    wrong    decrypt_on_use=True    key_path=${KEY_PATH}

            *** Test Cases ***
            Wrong Password
                Log    ${CIPHER}
            """)
        assert run.rc == 0, run.console  # reported as listener error, the test goes on
        assert 'Wrong password' in run.output
        run.assert_no_leak()

    def test_disabled_by_default(self, robot_env):
        run = robot_env(f"""
            *** Settings ***
            {LIBRARY}

            *** Test Cases ***
            Default
                Should Start With    ${{CIPHER}}    crypt:
            """)
        assert run.rc == 0, run.console


def test_init_arguments_are_typed():
    from CryptoLibrary import CryptoLibrary

    parameters = inspect.signature(CryptoLibrary.__init__).parameters
    assert parameters['variable_decryption'].annotation is bool
    assert parameters['decrypt_on_use'].annotation is bool
    assert parameters['decrypt_on_use'].default is False


def test_argument_documentation(tmp_path):
    """Robot Framework 7.5 documents arguments separately, older versions show the section."""
    import json

    from robot.libdoc import libdoc

    output = tmp_path / 'CryptoLibrary.json'
    libdoc('CryptoLibrary', str(output), format='JSON', quiet=True)
    spec = json.loads(output.read_text(encoding='utf-8'))
    init = spec['inits'][0]
    keyword = next(kw for kw in spec['keywords'] if kw['name'] == 'Get Decrypted Text')
    if RF_VERSION >= (7, 5):
        assert all(arg['doc'] for arg in init['args'])
        assert keyword['args'][0]['doc']
        assert keyword['returnDoc']
        assert 'Arguments:' not in init['doc']
    else:
        for name in ('password', 'variable_decryption', 'key_path', 'decrypt_on_use'):
            assert f'<tt class="docutils literal">{name}</tt>' in init['doc']
        assert 'Arguments:' in init['doc']

"""Drives the interactive CryptoLibrary command line tool with scripted answers.

Each answer is one string per prompt, e.g. ``questions=Open config`` or
``password1=secret|password2=secret`` for prompts with several questions. Questions whose
``when`` condition is false are skipped, like questionary does it.
"""

import contextlib
import io

from robot.api.deco import keyword, library

import CryptoLibrary.__main__ as cli


@library(scope='TEST')
class CliDriver:
    def __init__(self):
        self.asked: list[str] = []
        self.output = ''

    @keyword
    def run_cryptolibrary_cli(self, key_path: str, *answers: str):
        """Runs ``python -m CryptoLibrary`` in ``key_path`` with the given answers."""
        scripted = [dict(part.split('=', 1) for part in answer.split('|')) for answer in answers]

        def prompt(questions, **_kwargs):
            if not scripted:
                raise AssertionError(f'Unexpected prompt: {[q["message"] for q in questions]}')
            given, result = scripted.pop(0), {}
            # Deliberately like utest/conftest.py::ScriptedPrompt: atest and utest are separate.
            for question in questions:
                when = question.get('when')
                if when is not None and not when(result):
                    continue
                self.asked.append(question['message'])
                value = given[question['name']]
                choices = question.get('choices')
                if choices is not None and value not in choices:
                    raise AssertionError(f'{value!r} is not one of {choices}')
                result[question['name']] = question.get('filter', lambda v: v)(value)
            if set(given) - set(result):
                raise AssertionError(f'Answers for questions not asked: {set(given) - set(result)}')
            return result

        original = cli.qprompt, cli.qprint
        cli.qprompt, cli.qprint = prompt, lambda text, **_kwargs: print(text)
        stdout = io.StringIO()
        try:
            with contextlib.redirect_stdout(stdout):
                encrypter = cli.Encrypter()
                encrypter.key_path = key_path
                encrypter.main()
        finally:
            cli.qprompt, cli.qprint = original
            self.output = stdout.getvalue()
        if scripted:
            raise AssertionError(f'Unused answers: {scripted}')

    @keyword
    def cli_should_have_asked(self, text: str):
        if not any(text in question for question in self.asked):
            raise AssertionError(f'{text!r} was not asked. Asked: {self.asked}')

    @keyword
    def cli_should_not_have_asked(self, text: str):
        if any(text in question for question in self.asked):
            raise AssertionError(f'{text!r} was asked. Asked: {self.asked}')

    @keyword
    def cli_output_should_contain(self, text: str):
        if text not in self.output:
            raise AssertionError(f'{text!r} not in output:\n{self.output}')

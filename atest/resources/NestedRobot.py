"""Runs a Robot Framework suite in a separate process and inspects its results.

For behaviour that a test cannot observe about itself, e.g. how often a warning is
written to the execution errors of a run.
"""

import subprocess
import sys
from pathlib import Path

from robot.api import ExecutionResult
from robot.api.deco import keyword, library
from robot.libraries.BuiltIn import BuiltIn


@library(scope='SUITE')
class NestedRobot:
    def __init__(self):
        self._result = None

    @keyword
    def run_nested_suite(self, path: str, **variables) -> int:
        """Runs the suite file ``path`` with the given variables, returns the return code.

        Keep nested suites in directories starting with ``_``, which Robot Framework skips
        in the normal acceptance test run.
        """
        output_dir = (
            Path(BuiltIn().get_variable_value('${OUTPUT_DIR}')) / 'nested' / Path(path).stem
        )
        output_dir.mkdir(parents=True, exist_ok=True)
        # A separate process: robot.run() inside a running execution breaks its output.
        command = [sys.executable, '-m', 'robot', '--outputdir', str(output_dir)]
        command += ['--log', 'NONE', '--report', 'NONE']
        for key, value in variables.items():
            command += ['--variable', f'{key}:{value}']
        process = subprocess.run([*command, path], capture_output=True, text=True, check=False)
        output = output_dir / 'output.xml'
        if not output.exists():
            raise RuntimeError(
                f'Nested run wrote no output.xml:\n{process.stdout}\n{process.stderr}'
            )
        self._result = ExecutionResult(str(output))
        return process.returncode

    @keyword
    def nested_warning_count_should_be(self, text: str, count: int) -> None:
        """Fails unless exactly ``count`` warnings of the nested run contain ``text``."""
        if self._result is None:
            raise AssertionError('Run Nested Suite first.')
        warnings = [m.message for m in self._result.errors.messages if m.level == 'WARN']
        matching = [w for w in warnings if text in w]
        if len(matching) != count:
            raise AssertionError(f'Expected {count} warning(s) with {text!r}, got {matching}')

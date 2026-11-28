"""Development tasks. Run ``invoke --list`` to see all of them.

Set up a development environment with::

    pip install -e . --group dev      # pip >= 25.1
    # or
    uv sync
"""

from __future__ import annotations

import inspect
import shutil
import sys
from pathlib import Path

from invoke import Context, Exit, task

ROOT = Path(__file__).parent
SRC = ROOT / 'src'
DIST = ROOT / 'dist'
DOCS = ROOT / 'docs'
RESULTS = ROOT / 'results'
README = ROOT / 'README.rst'
PYTHON_PATHS = 'src utest atest tasks.py'


def _q(path: object) -> str:
    """Quote a path for the shell; works for POSIX shells and cmd.exe."""
    return f'"{path}"'


PYTHON = _q(sys.executable)


def _run(ctx: Context, command: str, **kwargs):
    return ctx.run(command, pty=sys.platform != 'win32' and sys.stdout.isatty(), **kwargs)


def _rf_major() -> int:
    from robot.version import VERSION

    return int(VERSION.split('.')[0])


@task
def clean(ctx: Context):
    """Remove build artifacts, caches and test results."""
    for path in (DIST, ROOT / 'build', RESULTS, ROOT / '.pytest_cache', ROOT / 'htmlcov'):
        shutil.rmtree(path, ignore_errors=True)
    for path in ROOT.glob('.coverage*'):
        path.unlink()
    for path in [*SRC.rglob('__pycache__'), *ROOT.glob('[ua]test/**/__pycache__')]:
        shutil.rmtree(path, ignore_errors=True)


@task
def lint(ctx: Context):
    """Check code style and lint rules with ruff (does not change files)."""
    _run(ctx, f'ruff check --no-fix {PYTHON_PATHS}')
    _run(ctx, f'ruff format --check {PYTHON_PATHS}')


@task(name='format')
def format_code(ctx: Context):
    """Format the code and apply safe lint fixes with ruff."""
    _run(ctx, f'ruff check --fix {PYTHON_PATHS}')
    _run(ctx, f'ruff format {PYTHON_PATHS}')


@task(help={'coverage': 'Measure coverage (default: on).', 'args': 'Extra pytest arguments.'})
def utest(ctx: Context, coverage: bool = True, args: str = ''):
    """Run the unit tests with pytest."""
    cov = '--cov --cov-report=term-missing --cov-report=xml' if coverage else ''
    _run(ctx, f'{PYTHON} -m pytest {cov} {args}')


@task(help={'args': 'Extra robot arguments, e.g. "--include smoke".'})
def atest(ctx: Context, args: str = ''):
    """Run the Robot Framework acceptance tests and check output.xml for leaked secrets."""
    output_dir = RESULTS / 'atest'
    shutil.rmtree(output_dir, ignore_errors=True)
    excludes = '--exclude require-rf7' if _rf_major() < 7 else ''
    result = _run(
        ctx,
        f'{PYTHON} -m robot --outputdir {_q(output_dir)} {excludes} {args} atest',
        warn=True,
    )
    leaks = _run(ctx, f'{PYTHON} atest/check_leaks.py {_q(output_dir / "output.xml")}', warn=True)
    if result.failed or leaks.failed:
        raise Exit('Acceptance tests failed.', code=1)


@task(pre=[utest, atest])
def test(ctx: Context):
    """Run unit and acceptance tests."""


@task
def readme(ctx: Context):
    """Generate README.rst from the CryptoLibrary docstring."""
    sys.path.insert(0, str(SRC))
    from CryptoLibrary import CryptoLibrary

    doc = inspect.cleandoc(CryptoLibrary.__doc__ or '')
    README.write_text(
        doc.replace('\\', '\\\\').replace('\\\\*', '\\*') + '\n', encoding='utf-8', newline='\n'
    )
    print(f'Generated {README.relative_to(ROOT)}')


@task
def docs(ctx: Context):
    """Generate the keyword documentation with libdoc."""
    DOCS.mkdir(exist_ok=True)
    _run(ctx, f'{PYTHON} -m robot.libdoc src/CryptoLibrary {_q(DOCS / "CryptoLibrary.html")}')


@task(pre=[readme])
def build(ctx: Context):
    """Build sdist and wheel into dist/ and verify their content."""
    shutil.rmtree(DIST, ignore_errors=True)
    _run(ctx, 'hatch build')
    check_dist(ctx)


@task
def check_dist(ctx: Context):
    """Verify that the built packages contain no key material and valid metadata."""
    import tarfile
    import zipfile

    forbidden = ('private_key.json', 'public_key.key', 'password_hash.json')
    names: list[str] = []
    for wheel in DIST.glob('*.whl'):
        with zipfile.ZipFile(wheel) as archive:
            names += archive.namelist()
    for sdist in DIST.glob('*.tar.gz'):
        with tarfile.open(sdist) as archive:
            names += archive.getnames()
    if not names:
        raise Exit('No packages found in dist/.', code=1)
    leaked = [name for name in names if name.endswith(forbidden)]
    if leaked:
        raise Exit(f'Key material found in packages: {leaked}', code=1)
    print(f'Checked {len(names)} files in dist/: no key material.')
    packages = ' '.join(_q(path) for path in sorted(DIST.iterdir()))
    _run(ctx, f'twine check --strict {packages}')


@task(
    pre=[lint, test, build],
    help={'repository': 'Target repository: "main" (PyPI) or "test" (TestPyPI).'},
)
def publish(ctx: Context, repository: str = 'test'):
    """Lint, test, build and upload to (Test)PyPI with hatch.

    Releases normally go through the GitHub "Release" workflow with trusted publishing.
    """
    answer = input(f'Upload {[p.name for p in DIST.iterdir()]} to {repository}? [y/N] ')
    if answer.strip().lower() != 'y':
        raise Exit('Aborted.', code=1)
    _run(ctx, f'hatch publish --repo {repository}')

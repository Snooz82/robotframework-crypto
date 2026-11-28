# Contributing

## Development setup

Requires Python >= 3.11 and pip >= 25.1 (for dependency groups) or [uv](https://docs.astral.sh/uv/).

```bash
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
python -m pip install --upgrade pip
pip install -e . --group dev
# or: uv sync
```

## Tasks

All recurring tasks are [invoke](https://www.pyinvoke.org/) tasks defined in `tasks.py`:

| Task             | What it does                                                          |
|------------------|-----------------------------------------------------------------------|
| `invoke lint`    | ruff lint + format check (changes nothing)                            |
| `invoke format`  | ruff format + safe lint fixes                                         |
| `invoke utest`   | pytest unit tests with coverage (`--args "-k name"` for extra args)   |
| `invoke atest`   | Robot Framework acceptance tests + leak check of `output.xml`         |
| `invoke test`    | `utest` and `atest`                                                   |
| `invoke readme`  | regenerate `README.rst` from the `CryptoLibrary` docstring            |
| `invoke docs`    | regenerate the keyword documentation `docs/CryptoLibrary.html`        |
| `invoke build`   | build sdist + wheel with hatch, check for key material and metadata   |
| `invoke publish` | lint, test, build and upload with `hatch publish` (default: TestPyPI) |
| `invoke clean`   | remove build artifacts, caches and results                            |

`README.rst` is generated: edit the docstring in `src/CryptoLibrary/__init__.py` and run
`invoke readme`. CI fails if both are out of sync.

## Tests

- `utest/` – pytest. Every test works on a throw-away key store in a temporary directory and
  uses the cheapest argon2 parameters to stay fast. Never point tests at a real key store.
- `atest/` – Robot Framework suites. `atest/resources/TestKeyStore.py` creates a key pair in
  `${OUTPUT_DIR}/keys` and random secrets that contain a canary marker.
  `atest/check_leaks.py` fails the run if that marker shows up in `output.xml`.
- Bugs are fixed test first: write a failing test that reproduces the bug, then fix it.

## Releasing

Releases are uploaded to PyPI by hand with `invoke publish`. `hatch publish` asks for the
credentials, or reads them from `HATCH_INDEX_USER=__token__` and `HATCH_INDEX_AUTH=<API token>`.

1. Set the version in `src/CryptoLibrary/version.py` (`CryptoLibrary` and `CryptoClient` share
   it). Run `invoke readme docs` and commit.
2. Tag the commit: `git tag v<version>` and push the tag.
3. `invoke publish` – lints, tests, builds and uploads to TestPyPI. Check the package there,
   e.g. `pip install --index-url https://test.pypi.org/simple/ --extra-index-url https://pypi.org/simple/ robotframework-crypto==<version>`.
4. `invoke publish --repository main` – uploads the same version to PyPI.
5. Publish the GitHub release for the tag with the release notes.
6. Publish the security advisories that are fixed in this version, close the issues of the
   milestone and the milestone.

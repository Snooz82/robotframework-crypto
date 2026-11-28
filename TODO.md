# TODO

Known issues found while reviewing the code base (2026-11-28).
Each bug fix starts with a failing test that reproduces it (TDD).

## Bugs

- [x] **Readme file name case mismatch** – `setup.py` opened `README.rst`, but the file was
  `Readme.rst`. Building on a case-sensitive file system (Linux, CI) failed.
  *(Fixed in Stage 1: `setup.py` removed, file renamed to `README.rst`.)*
- [x] **Secrets leak through failure messages** *(Fixed in Stage 2, GitHub #18.)* – the status message of a failing keyword or
  test (`<status>` in `output.xml`) is not masked. `Should Be Equal    ${secret}    other`
  or `Fail    msg ${secret}` writes the plain text to `output.xml`, log and report.
  (Found in Stage 1 while writing log masking tests.)
- [x] **FOR loop variables leak on RF 6** – masking of FOR iteration variables relies on the
  `start_for_iteration` listener method that only exists since RF 7.
  *(Resolved in Stage 2: Robot Framework >= 7.1 is required.)*
- [x] **`CryptoClient` crashes on an invalid public key** *(Fixed in Stage 2.)* – `set_public_key_from_string` calls
  `questionary.print(e)` with the exception object, which raises
  `AttributeError: 'ValueError' object has no attribute 'replace'`.
- [x] **`CryptoClient` opens a nested main menu** *(Fixed in Stage 2.)* – after "Set public key from string",
  `self.main_menu()` is called inside the running main menu, so "Quit" has to be chosen twice.
- [x] **Overlapping secrets are only partly concealed** – with the secrets `abc` and `abcdef`,
  the pattern `abc|abcdef` turned `abcdef` into `***def`. *(Found and fixed in Stage 2.)*
- [x] **`IndexError` hides the real error on corrupt key files** *(Fixed in Stage 2.)* –
  `CryptoUtility._read_dict_from_json_file` and `_read_bytes_as_b64_from_file` print
  `e.args[1]`. A `json.JSONDecodeError` (and many other exceptions) only has one arg, so a
  corrupt `private_key.json` raises `IndexError` instead of a meaningful message.
- [x] **Empty secret breaks log masking** *(Fixed in Stage 2.)* – if `Conceal Text In Logs` receives `''` or a decrypted
  value is empty, `CryptoLibrary.secret_pattern` becomes a pattern that matches the empty string
  and `***` is inserted between every character of every log message.
- [x] **Log masking regex is rebuilt for every log message** *(Fixed in Stage 2.)* – `secret_pattern` is a property that
  re-compiles the pattern on each access (performance; called per message and per FOR iteration).
- [x] **`key_path` documentation is wrong** *(Fixed in Stage 2.)* – docs say a relative path is relative to
  `cryptoutility.py`; it is actually resolved against the current working directory.
- [ ] **Default key store lives inside the installed package** (`CryptoLibrary/keys`) – keys can
  get lost on reinstall/upgrade of the package. Consider a user/config directory instead.
- [x] **`CryptoUtility(password=...)` is ignored** *(Fixed in Stage 2.)* – `__init__` sets `self.password = password`
  and then overwrites `self._password_hash = None` a few lines later. Callers must set
  `crypto.password` after construction. (Found while writing unit tests.)
- [x] **Failed key import continues the flow** *(Fixed in Stage 2.)* – in `Encrypter.set_key_pair_from_string`, a failed
  `set_private_key` recursively calls `configure_key_pair()`, and after returning continues with
  "set new password / export key pair".
- [x] **Missing space in error messages** *(Fixed in Stage 2.)* – `Permission Denied.key_path: ...` in
  `CryptoUtility.key_path` and `Encrypter.set_key_path`.
- [ ] **Menus navigate via recursion** – every menu action calls the parent menu again, growing the
  call stack with every interaction (`RecursionError` in long sessions, confusing control flow).

## Security / design

- [x] **Logged text was evaluated as Python code** – `_log_message` passed every message that
  looks like `${...} = ...` to `BuiltIn.get_variable_value()`, which evaluates extended variable
  syntax. Logged untrusted text (HTTP response, page content) could run arbitrary code once a
  secret was decrypted. Affects 0.4.2. *(Found in the Stage 2 review, fixed.)*

- [x] **`password_hash.json` is password-equivalent** – it stores SHA-512(password), which is the
  exact input to the argon2 KDF. Whoever has that file can unlock the private key; it gives no
  protection beyond hiding the original password. *Won't fix (by design: it is a saved
  password). Documented in Stage 2.*

## Found in the Stage 2 review (fixed unless noted)

- [x] Names, documentation, tags, metadata and control structure messages were not concealed.
  Test and GROUP names cannot be concealed (written before listeners run) – *documented*.
- [x] Escaped forms of secrets (repr, JSON) were not concealed.
- [x] Private key files were world-readable.
- [x] One invalid `crypt:` variable stopped all automatic decryption.
- [x] CLI crashed on invalid cipher texts, a wrong password, a missing key pair and Ctrl+C.
- [x] Malformed `private_key.json` raised raw errors; argon2 parameters were not validated.
- [x] `Unsuppress Logging` without/after double `Suppress Logging`, declined CLI key path,
  whitespace around cipher texts.
- [ ] Concealing only works in suites that import CryptoLibrary – *won't fix, documented*.
- [ ] `Log To Console` / `Log … console=True` are not concealed – *won't fix, documented*.
- [ ] Failure messages are concealed before `Run Keyword And Expect Error` / `TRY/EXCEPT` match
  them (side effect of #18) – *documented, decision pending*.
- [x] GitHub #22: no decryption when the library is imported in Suite Setup – *fixed*.

## GitHub issue triage (2026-11-28)

Open bugs with a fix plan (details in the triage comment on each issue):

- [x] #14 SeleniumLibrary plugin ignores password and `key_path` of the CryptoLibrary import.
- [ ] #15 CLI asks "regenerate?" without an existing key pair and silently replaces one.
- [x] #22 `variable_decryption` when imported with `Import Library` in Suite Setup.
- [x] #23 remaining: the "could not be decrypted" warning is shown twice (suite + test start).
- [ ] #29 CLI "Set key pair from string" should also accept the path of `private_key.json`.

Fixed on this branch: #16, #18, #19 (message), #21, #23, #24, #33. To close with the release:
#13 (Python 3.8 only), #28 (no TRACE leak).

Feature requests / questions (not triaged on GitHub yet): #1, #2, #3, #4, #5, #10, #17, #26.

## Cleanup

- [ ] `CryptoLibrary.disable_logging` attribute is never used.
- [x] Docs still mention Python >= 3.6 / Python 2. *(Fixed in Stage 1.)*
- [x] Acceptance test `atest/test.robot` depends on a developer's local key pair in the default
  key path. *(Fixed in Stage 1: atests create a throw-away key pair and check for leaks.)*
- [x] No unit tests for `CryptoUtility`. *(Fixed in Stage 1: `utest/`, 95 % branch coverage.)*

## Roadmap

- Stage 1: tooling – tests, invoke tasks, pyproject.toml/hatchling, ruff, GitHub Actions.
- Stage 2: bug fixing (TDD), security review, triage of open GitHub issues.
- Stage 3: support Robot Framework `Secret` type.

## Release notes (to collect)

- The SeleniumLibrary plugin uses the password and `key_path` of an imported CryptoLibrary
  (#14). Before, it always used the default key path with a saved password. Setups that
  encrypted the plugin's values with the default key pair while importing CryptoLibrary with
  another `key_path` must use plugin arguments: `plugins=CryptoLibrary.Plugin;key_path=...`.
- New private key files are written with mode 0600, new key directories with 0700.
- Failure messages are concealed before `Run Keyword And Expect Error` / `TRY/EXCEPT` see them.
- Requires Python >= 3.11 and Robot Framework >= 7.1.

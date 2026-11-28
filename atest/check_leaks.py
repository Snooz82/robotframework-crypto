"""Fails if a plain text secret created by ``TestKeyStore`` leaked into an output file."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent / 'resources'))

from TestKeyStore import CANARY_MARKER


def main(paths: list[str]) -> int:
    leaks = 0
    for path in paths:
        # Case-insensitive, so that derived values like ``secret.upper()`` are found, too.
        content = Path(path).read_text(encoding='utf-8').casefold()
        count = content.count(CANARY_MARKER.casefold())
        if count:
            print(f'{path}: secret leaked {count} time(s)')
            leaks += count
    if not leaks:
        print(f'No leaked secrets found in: {", ".join(paths)}')
    return 1 if leaks else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))

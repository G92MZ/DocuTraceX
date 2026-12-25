"""Run the bundled AutoIt-Ripper on one file in its own process:
``python -I run_autoit_ripper.py IN OUT_DIR`` (the same as ``-m autoit_ripper.cli``)."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))      # -I does not add the script's folder

from autoit_ripper import opcodes  # noqa: E402
from autoit_ripper.cli import main  # noqa: E402

# the numbers of a compiled script are signed: read as they are, ``For $i = 0 To -1 + UBound($a)`` ran four thousand
# million times, and the strings under a key that is a negative number did not come out
opcodes.OPCODES[0x05] = lambda s: str((s.u32() ^ 0x80000000) - 0x80000000)
opcodes.OPCODES[0x10] = lambda s: str((s.u64() ^ (1 << 63)) - (1 << 63))

if __name__ == "__main__":
    sys.argv = ["autoit-ripper", *sys.argv[1:]]
    sys.exit(main())

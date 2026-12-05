"""Allow running the VoiceGuard CLI as ``python -m voiceguard``."""

import sys

from voiceguard.cli import main

if __name__ == "__main__":
    sys.exit(main())

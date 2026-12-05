#!/usr/bin/env python
"""Script to run adversarial tests."""

import asyncio
import sys
from pathlib import Path

# Add project root and src to path
project_root = Path(__file__).parent.parent
sys.path.insert(0, str(project_root))
sys.path.insert(0, str(project_root / "src"))

from tests.adversarial.runner import main as adversarial_main  # noqa: E402


def main():
    # Pass command line arguments to the adversarial main
    sys.argv[0] = "adversarial"
    asyncio.run(adversarial_main())


if __name__ == "__main__":
    main()

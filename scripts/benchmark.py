#!/usr/bin/env python
"""Script to run benchmarks."""

import asyncio
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from voiceguard.benchmarking.runner import main as benchmark_main


def main():
    # Pass command line arguments to the benchmark main
    sys.argv[0] = "benchmark"
    asyncio.run(benchmark_main())


if __name__ == "__main__":
    main()

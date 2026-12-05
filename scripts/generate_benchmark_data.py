#!/usr/bin/env python
"""Script to generate benchmark datasets."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from voiceguard.benchmarking.generator import generate_benchmark_data


def main():
    output_dir = Path("data/benchmark")
    counts = [1000, 10000, 100000]

    if len(sys.argv) > 1:
        counts = [int(x) for x in sys.argv[1:]]

    print(f"Generating benchmark datasets: {counts}")
    generate_benchmark_data(output_dir, counts, seed=42)
    print("Done!")


if __name__ == "__main__":
    main()

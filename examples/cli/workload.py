"""A small, deterministic workload for the trace/build/run walkthrough."""

import os


def report():
    os.write(1, b"hello from secimport\n")


if __name__ == "__main__":
    report()

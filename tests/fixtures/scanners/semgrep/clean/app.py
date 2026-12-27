"""Clean fixture for the Semgrep adapter tests."""

import subprocess
import sys


def run_list(command: list[str]) -> int:
    return subprocess.run(command, shell=False, check=False).returncode


def literal_eval() -> object:
    return eval("1 + 1")


if __name__ == "__main__":
    sys.exit(run_list(["true"]))

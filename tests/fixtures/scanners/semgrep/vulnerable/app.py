"""Deliberately vulnerable fixture for the Semgrep adapter tests."""

import subprocess


def run_user_command(command: str) -> int:
    return subprocess.run(command, shell=True, check=False).returncode


def evaluate(expression: str) -> object:
    return eval(expression)

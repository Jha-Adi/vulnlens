"""Nightly maintenance script for the log server."""
import os
import subprocess


def disk_report():
    """Return the five fullest file systems."""
    result = subprocess.run("df -h | sort -k5 -r | head -n 5", shell=True, capture_output=True, text=True)
    return result.stdout


def clear_screen():
    os.system("clear")


if __name__ == "__main__":
    clear_screen()
    print(disk_report())

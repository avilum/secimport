"""A harmless process-creation witness used by the secure_import example."""

import subprocess


def malicious():
    subprocess.run(["/bin/true"], check=True)


if __name__ == "__main__":
    malicious()

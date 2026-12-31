#!/bin/sh
set -eu
cd "$(dirname "$0")"
exec python3 create_profile_from_yaml.py example.yaml "${1:-example}"

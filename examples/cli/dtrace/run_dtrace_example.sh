#!/bin/sh
set -eu
cd "$(dirname "$0")"
exec dtrace -q -s example.d -c "python3 ../workload.py"

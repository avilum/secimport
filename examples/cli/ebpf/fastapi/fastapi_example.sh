#!/bin/sh
set -eu
cd "$(dirname "$0")"
secimport trace --entrypoint fastapi_main.py
secimport build
exec secimport run --entrypoint fastapi_main.py

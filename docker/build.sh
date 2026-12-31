#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
exec docker build --build-arg "PYTHON_IMAGE=${PYTHON_IMAGE:-python:slim}" -t secimport -f docker/docker/Dockerfile .

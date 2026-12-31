# Contributing

The Rust command parser, policy builder and supervisor are under `src/`. The
kernel code, libbpf loader and CPython probe bootstrap are under
`secimport/backends/ebpf/`. Changes to embedded inputs require rebuilding the
Rust executable. CI rebuilds on native AArch64 and x86-64 runners before testing.

```sh
python3 -m pip install .
scripts/check.sh
```

The checks cover Rust formatting, Clippy, Rust unit tests and the Python API.
For kernel or supervisor changes, rebuild the native assets, exercise the image
matrix and include the matching architecture and kernel in the pull request.
The matrix writes resolved image digests to its JSON report.
[Build instructions](INSTALL.md) · [Kernel integration tests](TESTING.md)

## Before a GitHub release

Wait for **Linux native backend** to pass on the commit you plan to tag.
The two Linux jobs test the architecture-specific executables. The package
job builds the source archive and wheel, compares their native files with
the tested builds, runs Twine and starts the installed CLI outside the checkout.
You can rerun this workflow manually without publishing.

Check that the repository has a valid `PYPI_API_TOKEN` for secimport.
Publishing a GitHub release, including a prerelease, repeats the checks
and uploads those distributions to PyPI. Use the version in `pyproject.toml`
with an optional leading `v`, for example `v0.12.0rc1`.

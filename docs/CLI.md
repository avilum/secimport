# Linux CLI

Use `secimport trace app.py`, `secimport build`, then `secimport run app.py`.
The named options below remain available for existing scripts.

```sh
secimport trace --python-interpreter /usr/local/bin/python3 --entrypoint app.py -o trace.log
secimport build --trace-file trace.log --output-yaml-file policy.yaml
secimport run --entrypoint app.py --policy policy.yaml --sandbox-logfile sandbox.log
```

| Command | Behavior |
| --- | --- |
| `trace` | Launch CPython and record syscall counts by Python filename. Omit the entrypoint for a shell. `shell` is an alias. |
| `trace-pid PID` | Attach to the static function probes of an existing CPython process. |
| `build` | Read a complete native trace or a legacy count log. Write a YAML policy, JSON module summary, comma-separated syscall list, and an nsjail launcher for existing consumers. |
| `run` | Load a YAML policy, then launch the script or shell. Default to logging violations. Use `--pid PID` to attach to an existing process. |
| `report [LOG]` | Summarize module activity from a trace or sandbox log. Defaults to `trace.log`. Add `--compare BEFORE` to show new module/syscall pairs. |
| `doctor` | Run a temporary script to check Python startup, eBPF attribution and seccomp replay. |
| `demo [dependency\|agent\|update]` | Run a [local example](EXAMPLES.md#built-in-demos) in a disposable directory. |
| `interactive` | Trace an interactive session, build its policy, then start a second session in audit mode. End each session with EOF. |

`--python-interpreter` defaults to `python3` for the standalone binary. The
Python package selects its own interpreter. The bootstrap uses isolated mode.
Install application dependencies in the selected virtual environment or system
site directory. User-site packages and PYTHONPATH are excluded. Workload input and output are
inherited. Normal exits preserve the target status. Signal termination returns
128 plus the signal number, including 137 for SIGKILL and 159 for SIGSYS on
the supported ABIs. Errors during setup or trace finalization return nonzero.

Choose one of `--stop-on-violation` and `--kill-on-violation` to act on
module-level violations. SIGSTOP suspends the target until an operator
continues or terminates it. `--seccomp` adds a process-wide syscall filter
for a launched workload and can be combined with either module-level action.

Use `--output-json-file` and `--output-syscalls-file` to choose the summary
paths. Keep outputs, entrypoints and input policies distinct. Native traces
with a missing completion footer are rejected. The JSON summary is intended
for analysis. Supply the YAML policy to `run`. The legacy
`--sandbox-executable path/sandbox.bt` spelling selects `path/policy.yaml`.
The build flag `--destructive` writes metadata for legacy exporters.

[Policy format](YAML_PROFILES.md) · [PID attachment](TRACING_PROCESSES.md)

## Output

- `--json` writes one JSON result to stdout. Script output moves to stderr.
  Use it with individual commands. The combined `interactive` command is human-only.
- `-q` or `--quiet` skips summaries. Application output, errors and violation
  warnings remain visible. Use this separately from `--json` and `--verbose`.
- `-v` or `--verbose` shows syscall names and counts for traces and reports,
  policy entries for builds and the changed code for demos.
- `--no-color` or the `NO_COLOR` environment variable disables CLI colors.
  Script colors are controlled by the application.

```sh
secimport report --verbose
secimport report sandbox.log --json
secimport report after.log --compare before.log --json
```

The JSON report maps filenames to syscall counts under `modules`. The
`violations` array contains logged module alerts. A comparison filters the
counts to new pairs and retains alerts from the later log. Counts changing
for an existing pair do not count as a new call. Activity labels are hints.
For example, a socket may be local and a write may target stdout.
`general_requirements` collects unattributed calls. It is excluded from
the module count. Seccomp can terminate a process before a module alert
is recorded. Check the exit code and signal as well.

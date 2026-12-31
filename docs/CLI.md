# Linux CLI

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

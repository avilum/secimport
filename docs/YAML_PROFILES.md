# Policy format

```yaml
modules:
  general_requirements:
    syscall_allowlist: [exit_group]
  /srv/app.py:
    syscall_allowlist: [write]
```

Each key is the Python frame filename recorded in the trace. Frozen modules
can have names such as `<frozen importlib._bootstrap>`. Keep the application
paths and interpreter consistent between training and replay.
`general_requirements` allows its syscalls across modules. Unknown syscall
names fail validation against the native architecture table.

For launched scripts and shells, `build` includes `brk` in
`general_requirements`. CPython's allocator may need it during startup or
shutdown even when training missed it. This applies to traces marked
`# runtime: cpython`. Retrain older traces to get the new default.
`run` uses your policy as written, including any decision to remove `brk`.

The sample above illustrates the format. CPython startup, site packages and
application shutdown usually require additional calls. Train on representative
inputs, inspect the summaries and repeat in audit mode. Include only the
syscalls that the deployment needs.

For per-module eBPF checks, a record must match that module's list or the
general list. For `run --seccomp`, secimport builds the union of all lists,
checks the syscall ABI and kills the process on an unlisted number. Removing
a syscall from a single module leaves it available to the seccomp filter
if another module still allows it. The optional boolean `destructive` field
is used by legacy exporters. [CLI reference](CLI.md)

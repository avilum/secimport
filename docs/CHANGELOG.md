# Changelog

## 0.12.0rc1 (unreleased)

- Move Linux trace, build and run to a standalone Rust executable. Embed the
  architecture-specific libbpf loader, compiled eBPF program and probe shim.
- Trace stock CPython in Debian and Alpine containers without a custom
  interpreter, bpftrace or runtime compilation.
- Add optional process-wide seccomp enforcement, capability dropping and
  checks for unexpected tracer exit or incomplete traces.
- Include the allocator's `brk` requirement in newly generated CPython policies.
- Track Python filenames per thread and wake the tracer when the process exits.
- Build and test both native Linux architectures in CI. Record exact image
  digests for the offline integration matrix.

Historical release notes are available on the [releases page](https://github.com/avilum/secimport/releases).

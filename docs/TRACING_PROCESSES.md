# Attach to a running process

```sh
secimport trace-pid 1234 -o trace.log
secimport run --pid 1234 --policy policy.yaml
```

The target must be a live CPython process built with static function entry
and return USDT probes. The loader resolves libpython in the target's mount
namespace or uses the executable for a statically linked interpreter.
Attribution starts when the probes observe Python execution.

For stock Python images, launch the process with `trace --entrypoint` or
`run --entrypoint`. This installs the probe shim before the application
starts. Kernel seccomp installation is available for this launch path only.

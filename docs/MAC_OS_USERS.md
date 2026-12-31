# macOS

Use Docker with a BPF-enabled Linux VM to trace Linux Python applications.
Select the Linux executable matching the VM architecture. The image matrix
runs the interpreter inside each official image and reports the VM kernel.
[Docker guide](../docker/README.md)

The Python package also provides a legacy DTrace backend for host-native
`secure_import`. It requires a DTrace-enabled CPython and host permission to
attach DTrace. Linux seccomp policies and Linux syscall numbers apply inside
the Linux VM. The Docker suite exercises Linux behavior only.

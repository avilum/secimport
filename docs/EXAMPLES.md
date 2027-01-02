# Examples

The [standard-library workload](../examples/cli/workload.py) writes one line
with `os.write`. Run it from the checkout or use the copy in the Docker image.

```sh
secimport trace --entrypoint examples/cli/workload.py
secimport build
secimport run --entrypoint examples/cli/workload.py --policy policy.yaml
```

The [container tests](../tests/containers/subject.py) contain short, isolated
examples of process creation, sockets, threads and file operations. Their
driver checks that each operation succeeds when allowed and is terminated
when denied. The [Python API examples](../examples/python_api/) illustrate
in-process module supervision. The HTTP and numerical examples require their
respective third-party packages.

## Compare two versions

Run these in a disposable directory inside the container. The two versions
of the local helper use the same filename so the comparison can match them.

```sh
mkdir demo-update && cd demo-update
echo 'import helper' > app.py
echo 'import _socket' > helper.py
secimport trace app.py -o before.log
secimport build --trace-file before.log
echo '_socket.socket().close()' >> helper.py
secimport trace app.py -o after.log
secimport report after.log --compare before.log
secimport run app.py
secimport report sandbox.log
secimport run app.py --seccomp
echo $?
```

Look for `socket` under `helper.py`. The socket never connects to a host.
The last command prints 159 on the supported Linux architectures when the
kernel terminates the script with SIGSYS. The original policy stays in
place because only the first trace was used to build it.

For a real upgrade, use the same interpreter, installation paths and inputs.
A new module path will appear as a new entry even if its contents are identical.
Inspect a new syscall before allowing it. A new observation alone does not
establish malicious behavior.

## Built-in demos

`secimport demo` uses a temporary local package and verifies a socket alert.
`secimport demo agent` simulates an agent calling a shell with a harmless
`exit 0` command. Both check that the original app runs under seccomp and
that the changed app exits with SIGSYS. The demo command itself exits zero
when the checks pass. `secimport demo update` compares a fixture before and
after it begins listing a directory. No model, API key or network is required.

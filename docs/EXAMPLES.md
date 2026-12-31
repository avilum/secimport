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

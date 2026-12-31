# Docker

```sh
docker/build.sh
docker/run.sh
```

The default image contains stock Python, the standalone Rust executable and
a standard-library example. Run the example inside the container.

```sh
secimport trace --entrypoint workload.py
secimport build
secimport run --entrypoint workload.py --policy policy.yaml
```

Set `PYTHON_IMAGE` to an official Python tag or digest when building.
The runtime image is assembled without downloading packages. To include the
optional Python API, build with `docker build --target python-api -t secimport-api -f docker/docker/Dockerfile .`.

The interactive launcher disables networking by default. Set `PORT=9000` to
enable networking and publish container port 8000 on the host loopback address.
It grants tracing capabilities to the supervisor. The regression suite can bind a prepared tracefs
mount read-only. Kernel privilege checks also apply to probe attachment. On
macOS both the kernel and the traced process live in the Docker VM.

The integration tests run independently of this image and resolve stock Python
image digests before disabling networking. [Hermetic test procedure](../docs/TESTING.md)

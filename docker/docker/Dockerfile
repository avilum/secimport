ARG PYTHON_IMAGE=python:slim
FROM ${PYTHON_IMAGE} AS cli
ARG TARGETARCH
COPY secimport/backends/ebpf/bin/ /opt/secimport-bin/
RUN case "$TARGETARCH" in arm64) machine=aarch64 ;; amd64) machine=x86_64 ;; *) exit 1 ;; esac \
    && cp "/opt/secimport-bin/$machine/secimport" /usr/local/bin/secimport \
    && secimport --version

FROM ${PYTHON_IMAGE} AS runtime
COPY --from=cli /usr/local/bin/secimport /usr/local/bin/secimport
WORKDIR /workspace
COPY examples/cli/workload.py ./workload.py
CMD ["/bin/sh"]

FROM runtime AS python-api
COPY pyproject.toml README.md /src/
COPY secimport /src/secimport
RUN pip install --no-cache-dir /src

FROM runtime AS default

# Trace an HTTP client

This example uses the optional `requests` package and makes an outbound HTTP
request. Run these commands from this directory with network access.

```sh
python3 -m pip install requests
secimport trace --entrypoint do_request.py
secimport build
secimport run --entrypoint do_request.py --policy policy.yaml
```

For an offline workload, use the [standard-library example](../../workload.py).

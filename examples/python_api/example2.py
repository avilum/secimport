"""Observe calls made by an imported module without terminating the process."""

from secimport import secure_import


if __name__ == "__main__":
    module = secure_import("http_request", allow_networking=True, log_network=True, destructive=False)
    module.invoke_http_request()

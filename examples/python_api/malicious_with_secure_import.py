from secimport import secure_import


if __name__ == "__main__":
    worker = secure_import("malicious", allow_shells=False)
    worker.malicious()

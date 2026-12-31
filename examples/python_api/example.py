from secimport import secure_import


if __name__ == "__main__":
    module = secure_import("decimal")
    print(module.Decimal("1.25") * 2)

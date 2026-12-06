# Mission 3.4: Check a download's fingerprint (answer)
import hashlib
import os


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(4096)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def verify(path, sums_path):
    name = os.path.basename(path)
    with open(sums_path) as f:
        for line in f:
            parts = line.split()
            if len(parts) == 2 and parts[1] == name:
                return parts[0] == sha256_file(path)
    return False


if __name__ == "__main__":
    sums = "data/downloads/SHA256SUMS"
    for path in ["data/downloads/scanner-tool.tar.gz", "data/downloads/mirror/scanner-tool.tar.gz"]:
        print(path, "OK" if verify(path, sums) else "MISMATCH")

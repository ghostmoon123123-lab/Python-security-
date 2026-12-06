# Mission 3.4: Check a download's fingerprint
import hashlib
import os


def sha256_file(path):
    # TODO: return the SHA-256 hex digest of the file.
    #       Read it in chunks (big files don't fit in memory).
    return ""


def verify(path, sums_path):
    # TODO: sums_path has lines like "<hash>  <filename>".
    #       Find the line for this file's name (os.path.basename(path))
    #       and return True if the hash matches. False otherwise.
    return False


if __name__ == "__main__":
    sums = "data/downloads/SHA256SUMS"
    for path in ["data/downloads/scanner-tool.tar.gz", "data/downloads/mirror/scanner-tool.tar.gz"]:
        print(path, "OK" if verify(path, sums) else "MISMATCH")

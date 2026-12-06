# Mission 3.2: Magic bytes (extensions lie)

MAGIC = {
    b"\x7fELF": "elf",       # Linux program
    b"\x89PNG": "png",
    b"%PDF": "pdf",
    b"PK\x03\x04": "zip",
}


def real_type(path):
    # TODO: read the first bytes of the file and return the type from
    #       MAGIC whose key the file starts with, or "unknown"
    return "unknown"


def hex_head(path, n=4):
    # TODO: return the first n bytes as hex, like "7f 45 4c 46"
    return ""


if __name__ == "__main__":
    import os
    for name in sorted(os.listdir("data/samples")):
        path = os.path.join("data/samples", name)
        print(f"{name:<12} {hex_head(path):<12} {real_type(path)}")

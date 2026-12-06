# Mission 3.2: Magic bytes (answer)

MAGIC = {
    b"\x7fELF": "elf",       # Linux program
    b"\x89PNG": "png",
    b"%PDF": "pdf",
    b"PK\x03\x04": "zip",
}


def real_type(path):
    with open(path, "rb") as f:
        head = f.read(8)
    for magic, kind in MAGIC.items():
        if head.startswith(magic):
            return kind
    return "unknown"


def hex_head(path, n=4):
    with open(path, "rb") as f:
        return f.read(n).hex(" ")


if __name__ == "__main__":
    import os
    for name in sorted(os.listdir("data/samples")):
        path = os.path.join("data/samples", name)
        print(f"{name:<12} {hex_head(path):<12} {real_type(path)}")

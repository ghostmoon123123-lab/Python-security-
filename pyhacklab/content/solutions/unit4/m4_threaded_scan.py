# Mission 4.4: Threaded port scanner (answer)
import socket
import time
from concurrent.futures import ThreadPoolExecutor


def is_open(host, port, timeout=0.5):
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def scan(host, ports, workers=100, timeout=0.5):
    def check(port):
        return port, is_open(host, port, timeout)

    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = pool.map(check, ports)
    return sorted(port for port, up in results if up)


if __name__ == "__main__":
    start = time.perf_counter()
    found = scan("127.0.0.1", range(40000, 40100))
    print(found, f"in {time.perf_counter() - start:.2f}s")

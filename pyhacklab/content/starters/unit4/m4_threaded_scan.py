# Mission 4.4: Threaded port scanner
import socket
import time
from concurrent.futures import ThreadPoolExecutor


def is_open(host, port, timeout=0.5):
    # Done for you (it's your 4.1)
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def scan(host, ports, workers=100, timeout=0.5):
    # TODO: check every port with is_open(), using a ThreadPoolExecutor
    #       with `workers` threads. Return the open ports, sorted.
    return []


if __name__ == "__main__":
    start = time.perf_counter()
    found = scan("127.0.0.1", range(40000, 40100))
    print(found, f"in {time.perf_counter() - start:.2f}s")

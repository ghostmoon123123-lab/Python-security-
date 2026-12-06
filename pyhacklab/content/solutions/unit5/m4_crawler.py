# Mission 5.4: Crawl the lab (answer)
import re
from urllib.parse import urldefrag, urljoin, urlparse

import requests

SKIP_WORDS = ("logout", "set-up", "setup", "reset", "delete", "edit")


def extract_links(html):
    return re.findall(r'href=["\']([^"\']+)["\']', html, re.IGNORECASE)


def crawl(start, max_pages=30):
    host = urlparse(start).netloc
    queue = [start]
    seen = {start}
    fetched = []
    while queue and len(fetched) < max_pages:
        url = queue.pop(0)
        r = requests.get(url, timeout=5)
        fetched.append(url)
        if r.status_code != 200:
            continue
        for link in extract_links(r.text):
            full = urldefrag(urljoin(url, link)).url
            parts = urlparse(full)
            if parts.scheme not in ("http", "https") or parts.netloc != host:
                continue
            if any(word in full.lower() for word in SKIP_WORDS) or full in seen:
                continue
            seen.add(full)
            queue.append(full)
    return sorted(fetched)


if __name__ == "__main__":
    for url in crawl("http://127.0.0.1:40080/"):
        print(url)

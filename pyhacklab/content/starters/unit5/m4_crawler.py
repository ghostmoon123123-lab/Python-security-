# Mission 5.4: Crawl the lab
import re
from urllib.parse import urldefrag, urljoin, urlparse

import requests

# Links with these words can DO things (log you out, wipe a database).
# A careful crawler never clicks them.
SKIP_WORDS = ("logout", "set-up", "setup", "reset", "delete", "edit")


def extract_links(html):
    # Done for you: every href="..." value in the page
    return re.findall(r'href=["\']([^"\']+)["\']', html, re.IGNORECASE)


def crawl(start, max_pages=30):
    host = urlparse(start).netloc
    queue = [start]   # pages waiting to be fetched
    seen = {start}    # every page ever put in the queue
    fetched = []      # pages actually fetched (this is what you return)

    # TODO: while there's something in the queue and len(fetched) < max_pages:
    #   1. take the first url off the queue, GET it (timeout=5), add it to fetched
    #   2. if the status is 200, go through extract_links(r.text). For each link:
    #        full = urldefrag(urljoin(url, link)).url   (full URL, no #fragment)
    #        skip it unless its scheme is http/https and its netloc == host
    #        skip it if it contains any SKIP_WORDS, or it's already in seen
    #        otherwise add it to seen and to the end of the queue

    return sorted(fetched)


if __name__ == "__main__":
    for url in crawl("http://127.0.0.1:40080/"):
        print(url)

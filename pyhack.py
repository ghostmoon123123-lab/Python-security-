#!/usr/bin/env python3
"""Start PyHack Lab:  python pyhack.py

Other commands:
    python pyhack.py minilab      run the practice services until Ctrl-C
    python pyhack.py check 1.3    check one mission without the menus
"""

import sys

from pyhacklab.app import main

if __name__ == "__main__":
    sys.exit(main())

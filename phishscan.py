#!/usr/bin/env python3
"""PhishScan launcher - run this file.

    python phishscan.py                 interactive mode
    python phishscan.py email.eml       analyze a file (or several files / folders)
    python phishscan.py --setup         save your API keys
    python phishscan.py --help          all options

The code lives in src/phishscan/. Needs Python 3.8+ and nothing else.
"""

import os
import sys

if sys.version_info < (3, 8):
    sys.exit("PhishScan needs Python 3.8 or newer (you have %d.%d)." % sys.version_info[:2])

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "src"))

from phishscan.cli import main  # noqa: E402

if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\nStopped.")
        sys.exit(130)

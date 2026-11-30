#!/usr/bin/env python
"""poch — poc-harness CLI launcher (so you can run it without installing).

    python poch.py --help
    python poch.py run --config agent.yaml --profile profile.json --tui
    python poch.py selftest all

After `pip install -e .` the same thing is just: poch --help
"""
import sys

from cli.main import main

if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

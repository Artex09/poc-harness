#!/usr/bin/env python
"""
Convenience launcher so you don't have to remember `python -m agent.cli`.

    python run_agent.py --start-url https://target/ --goal "map + test IDOR"
    python run_agent.py --config agent.yaml
    python run_agent.py --provider claude --model claude-opus-5 --yes

All real work lives in agent/. Scope is always read from scope.yaml.
"""
import sys
from agent.cli import main

if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

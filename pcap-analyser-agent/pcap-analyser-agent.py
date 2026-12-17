#!/usr/bin/env python3
"""pcap-analyser — reads packet captures an operator attaches. Its programs and
description are in manifest.json beside this file; shared/analysis_runner.py
runs it. This file is the same for every file-analysis agent and is never
edited by hand.
"""
import sys
from pathlib import Path

import analysis_runner

if __name__ == "__main__":
    sys.exit(analysis_runner.main(Path(__file__).resolve().parent / "manifest.json"))

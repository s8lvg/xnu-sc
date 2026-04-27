#!/usr/bin/env python3

# /// script
# requires-python = ">=3.9"
# dependencies = ["playwright>=1.50"]
# ///

"""Loader victim executed by compressor-trace: open <url> in headless Chromium and wait."""

from time import sleep
import sys

from playwright.sync_api import TimeoutError as PwTimeoutError, sync_playwright

NAV_TIMEOUT_MS = 30_000
NETIDLE_TIMEOUT_MS = 5_000
POST_LOAD_MS = 2_000

url = sys.argv[1]
with sync_playwright() as p:
    browser = p.chromium.launch(headless=True)
    page = browser.new_context().new_page()
    page.goto(url, timeout=NAV_TIMEOUT_MS, wait_until="domcontentloaded")
    try:
        page.wait_for_load_state("networkidle", timeout=NETIDLE_TIMEOUT_MS)
    except PwTimeoutError:
        pass
    sleep(POST_LOAD_MS / 1000)
    browser.close()

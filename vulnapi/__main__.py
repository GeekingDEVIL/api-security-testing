"""`python -m vulnapi [port]` serves the vulnerable twin on 127.0.0.1."""

import sys

import uvicorn

uvicorn.run("vulnapi.app:app", host="127.0.0.1", port=int(sys.argv[1]) if len(sys.argv) > 1 else 8081)

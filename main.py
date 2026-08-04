"""Malicious URL Scanner — Entry Point.

Finds a free port, starts the FastAPI server, and opens the browser.
"""

import socket
import webbrowser
import os
import sys

from dotenv import load_dotenv

load_dotenv()


def find_free_port(start: int = 8000, max_attempts: int = 100) -> int:
    """Return an available TCP port starting from `start`."""
    for port in range(start, start + max_attempts):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            if sock.connect_ex(("127.0.0.1", port)) != 0:
                return port
    raise RuntimeError(
        f"No free port found in range {start}-{start + max_attempts}"
    )


def main() -> None:
    port = find_free_port()
    url = f"http://localhost:{port}"
    print(f"\n  Malicious URL Scanner → {url}")
    print("  Press Ctrl+C to stop\n")

    try:
        webbrowser.open(url)
    except Exception:
        pass

    import uvicorn

    uvicorn.run(
        "web.app:app",
        host="127.0.0.1",
        port=port,
        log_level="warning",
    )


if __name__ == "__main__":
    main()

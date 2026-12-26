"""Windows desktop smoke test. Requires a logged-in desktop and both AgentGuard binaries."""
import argparse
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import uuid


def request():
    from http.client import HTTPConnection
    from urllib.parse import urlsplit

    proxy = urlsplit(os.environ["HTTP_PROXY"])
    if proxy.hostname != "127.0.0.1":
        raise RuntimeError("Expected a local AgentGuard proxy")
    client = HTTPConnection(proxy.hostname, proxy.port, timeout=45)
    client.request("POST", "http://toast-test.invalid/agentguard-toast-test", "test")
    response = client.getresponse()
    if response.status != 403:
        raise RuntimeError(f"Expected HTTP 403, got {response.status}")
    print("confirmed 403", flush=True)
    # Keep the supervisor's window alive until the accessibility assertion finishes.
    deadline = time.monotonic() + 32
    while not Path(os.environ["AG_TEST_FINISHED"]).exists():
        if time.monotonic() >= deadline:
            raise RuntimeError("Desktop driver did not finish")
        time.sleep(0.1)


def verify(binary, console):
    with tempfile.TemporaryDirectory(prefix="ag-buttons-") as tmp:
        root = Path(tmp)
        workspace = root / "workspace"
        prior = root / "previous"
        workspace.mkdir()
        prior.mkdir()
        finished = root / "finished"
        env = dict(os.environ, AGENTGUARD_HOME=str(root / "data"), AG_TEST_FINISHED=str(finished),
                   AGENTGUARD_IPC_ENDPOINT=r"\\.\pipe\ag-" + uuid.uuid4().hex,
                   WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS="--force-renderer-accessibility",
                   WEBVIEW2_USER_DATA_FOLDER=str(root / "webview"), TOKIO_WORKER_THREADS="2")
        subprocess.run([binary, "run", "--no-ui", "--", sys.executable, "-I", "-c", "pass"],
                       cwd=prior, env=env, check=True, capture_output=True, timeout=30)
        args = ["--mission-control"] if console else []
        command = [binary, "run", *args, "--max-seconds", "50", "--",
                   sys.executable, "-I", str(Path(__file__).resolve()), "--child"]
        with subprocess.Popen(command, cwd=workspace, env=env, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT) as run:
            script = Path(__file__).with_name("check_approvals.ps1")
            try:
                result = subprocess.run(["powershell.exe", "-NoProfile", "-File", script,
                                         str(run.pid), *([] if console else ["-Toast"])], timeout=40)
            finally:
                finished.touch()
            output = run.communicate(timeout=60)[0]
        time.sleep(3)  # WebView2 releases its temporary profile asynchronously.
        if result.returncode or run.returncode or b"confirmed 403" not in output:
            raise RuntimeError(f"Approval test failed: {output[-500:]!r}")


if __name__ == "__main__":
    if sys.argv[1:] == ["--child"]:
        request()
    else:
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument("binary", type=Path)
        binary = parser.parse_args().binary.resolve(strict=True)
        for console in (True, False):
            verify(binary, console)
            print("Mission Control passed" if console else "Toast passed")

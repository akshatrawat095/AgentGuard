"""Check a preinstalled local Ollama model through a supervised child. Never pull a model."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import urllib.parse
import urllib.request
import uuid


def generate(model, options):
    origin = os.environ["OLLAMA_HOST"]
    url = urllib.parse.urlsplit(origin if "://" in origin else "http://" + origin)
    if url.hostname != "127.0.0.1" or url.scheme != "http":
        raise ValueError("Expected a local AgentGuard listener")
    client = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    body = json.dumps(dict(model=model, stream=False, keep_alive=0, think=False,
                           prompt="Reply with just the number equal to 3 times 7.",
                           options=options)).encode()
    request = urllib.request.Request(f"http://127.0.0.1:{url.port}/api/generate", data=body,
                                     headers={"Content-Type": "application/json"})
    with client.open(request, timeout=100) as response:
        result = json.load(response)
    if result.get("response", "").strip() != "21":
        raise RuntimeError("Local arithmetic answer mismatch")


def run(binary, model, port, *, mmap=False, gpu_layers=None, compare=False):
    with tempfile.TemporaryDirectory(prefix="ag-ollama-") as tmp:
        folder = Path(tmp) / "workspace"
        folder.mkdir()
        origin = f"http://127.0.0.1:{port}"
        client = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with client.open(origin + "/api/tags", timeout=5) as response:
            if model not in [m["name"] for m in json.load(response)["models"]]:
                raise ValueError("Model is unavailable locally")
        env = dict(os.environ, OLLAMA_HOST=origin, AGENTGUARD_HOME=str(Path(tmp) / "data"),
                   AGENTGUARD_IPC_ENDPOINT=(r"\\.\pipe\ag-" + uuid.uuid4().hex
                                            if os.name == "nt" else str(Path(tmp) / "ipc")))
        options = dict(num_predict=20, num_ctx=512, temperature=0)
        if mmap:
            options["use_mmap"] = True
        if gpu_layers is not None:
            if gpu_layers < 0:
                raise ValueError("GPU layer count must be nonnegative")
            options["num_gpu"] = gpu_layers
        child = [sys.executable, str(Path(__file__).resolve()), "--child", model, json.dumps(options)]
        if compare:
            subprocess.run(child, cwd=folder, env=env, check=True, timeout=115)
            print("Direct Ollama request passed", flush=True)
        subprocess.run([binary, "run", "--no-ui", "--max-seconds", "115", "--", *child],
                       cwd=folder, env=env, check=True, timeout=135)
        report = json.loads(subprocess.check_output([binary, "preview", "--activity"],
                                                    cwd=folder, env=env))[0]
        print({key: report[key] for key in ("requests", "reported_tokens", "turns")})
        if report["requests"] != 1 or report["turns"] != 1 or not report["reported_tokens"]:
            raise RuntimeError("Expected one supervised request and turn with usage")


if __name__ == "__main__":
    if sys.argv[1:2] == ["--child"]:
        generate(sys.argv[2], json.loads(sys.argv[3]))
    else:
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument("binary", type=Path)
        parser.add_argument("model")
        parser.add_argument("--port", type=int, default=11434)
        parser.add_argument("--mmap", action="store_true", help="Request memory-mapped model loading")
        parser.add_argument("--gpu-layers", type=int, help="Set num_gpu for the test request")
        parser.add_argument("--compare", action="store_true", help="Run the same prompt directly first")
        args = parser.parse_args()
        run(args.binary.resolve(strict=True), args.model, args.port,
            mmap=args.mmap, gpu_layers=args.gpu_layers, compare=args.compare)

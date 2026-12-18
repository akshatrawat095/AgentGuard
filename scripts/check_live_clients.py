"""Opt-in provider smoke test. Each run can consume account credits."""

import argparse
import ast
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import uuid


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("client", choices=["claude", "codex"])
    parser.add_argument("--live", action="store_true", required=True)
    parser.add_argument("--suggest-only", action="store_true", help="Codex returns a proposed expression for independent testing")
    parser.add_argument("--windows-sandbox", choices=["elevated"], help="Use the already configured Codex Windows sandbox")
    args = parser.parse_args()
    binary = args.binary.resolve(strict=True)
    root = Path(tempfile.mkdtemp(prefix="ag-client-"))
    project = root / "project"
    project.mkdir()
    env = dict(os.environ, AGENTGUARD_HOME=str(root / "data"),
               AGENTGUARD_IPC_ENDPOINT=(r"\\.\pipe\ag-" + uuid.uuid4().hex
                                        if os.name == "nt" else str(root / "ipc.sock")))
    source = project / "billing.py"
    source.write_text("def total(cents, quantity, shipping):\n    return cents + quantity + shipping\n")
    prompt = ("Fix billing.py in the current folder. Its code is " + " ".join(source.read_text().split()) + ". " +
              "Use the edit or apply_patch tool directly without shell commands. Multiply unit cents by quantity "
              "and add shipping once. Edit only billing.py. Do not run tests, use external "
              "services or access other folders. Reply briefly.")
    clients = {
        "claude": ["claude", "-p", prompt, "--max-budget-usd", "0.50",
                   "--no-session-persistence", "--strict-mcp-config", "--tools", "Read,Edit",
                   "--allowedTools", "Read(./billing.py),Edit(./billing.py)"],
        "codex": ["codex", "exec", "--ignore-user-config", "--ephemeral",
                  "--skip-git-repo-check", "--sandbox", "workspace-write", prompt],
    }
    suggestion = project / "suggestion.txt"
    if args.suggest_only:
        if args.client != "codex":
            parser.error("--suggest-only requires codex")
        clients["codex"] = ["codex", "exec", "--ignore-user-config", "--ephemeral",
                            "--skip-git-repo-check", "--sandbox", "read-only",
                            "--output-last-message", str(suggestion),
                            "No tools. Fix the expression cents + quantity + shipping to charge "
                            "unit cents per item and shipping once. Output only the Python expression "
                            "using those three variable names, without markdown or return."]
    if args.windows_sandbox:
        if args.client != "codex" or os.name != "nt":
            parser.error("--windows-sandbox is for Codex on Windows")
        clients["codex"][2:2] = ["-c", "windows.sandbox=" + args.windows_sandbox]
    # Only execute a small arithmetic function. Keep the check outside the editable directory.
    check = root / "check.py"
    def test():
        if source.is_symlink() or not source.is_file() or source.stat().st_size > 1024:
            return 1
        code = source.read_text()
        try:
            tree = ast.parse(code)
        except SyntaxError:
            return 1
        if any(not isinstance(node, (ast.Module, ast.FunctionDef, ast.arguments, ast.arg,
                                     ast.Return, ast.Name, ast.Load, ast.BinOp, ast.Mult, ast.Add))
               for node in ast.walk(tree)):
            return 1
        check.write_text(code + "\nassert [total(120,3,5), total(0,4,20), total(99,1,0)] == [365,20,99]\n")
        return subprocess.run([sys.executable, "-I", "-B", str(check)], cwd=root,
                              capture_output=True, timeout=5).returncode
    if test() == 0:
        raise RuntimeError("Broken fixture unexpectedly passed")
    result = subprocess.run([str(binary), "run", "--exclusive", "--no-ui",
                             "--max-seconds", "150", "--", *clients[args.client]],
                            cwd=project, env=env, capture_output=True, timeout=185)
    if args.suggest_only and suggestion.is_file():
        expression = suggestion.read_text(encoding="utf-8").strip()
        if len(expression) <= 80 and set(expression) <= set("centsquantityshipping *+()"):
            source.write_text("def total(cents, quantity, shipping):\n    return " + expression + "\n")
    passed = test() == 0
    rows = json.loads(subprocess.check_output([str(binary), "preview", "--activity"],
                                              cwd=project, env=env))
    log = (result.stdout + result.stderr).decode(errors="replace").lower()
    markers = [s for s in ("unauthorized", "403", "401", "429", "timed out", "certificate",
                           "permission denied", "invalid api key", "credit balance", "connection",
               "budget", "rate limit", "sandbox", "untrusted", "login required",
               "failed to create", "logon failure", "access is denied", "os error",
               "sandbox setup", "apply_patch", "read-only", "could not", "not permitted") if s in log]
    files = sorted(p.name for p in project.iterdir())
    print(json.dumps(dict(client=args.client, suggestion_only=args.suggest_only,
                          exit=result.returncode, fixed=passed, files=files,
                          requests=[r["requests"] for r in rows], markers=markers)))
    expected = ["billing.py", "suggestion.txt"] if args.suggest_only else ["billing.py"]
    return int(bool(result.returncode) or not passed or files != expected)


if __name__ == "__main__":
    sys.exit(main())

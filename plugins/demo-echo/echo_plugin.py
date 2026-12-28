"""Demonstration out-of-process SMH plugin using JSON-RPC over stdio."""
import json
import sys


def handle(req: dict) -> dict:
    op = req.get("op", "")
    args = req.get("args") or {}
    if op == "init":
        return {"ok": True, "result": {"initialized": True}}
    if op == "health":
        return {"ok": True, "result": {"status": "healthy", "detail": "demo_echo ready"}}
    if op == "shutdown":
        return {"ok": True, "result": {"shutdown": True}}
    if op == "echo":
        text = args.get("text")
        if not isinstance(text, str):
            return {"ok": False, "error": "missing string argument: text"}
        return {"ok": True, "result": {"echo": text, "length": len(text)}}
    if op == "word_count":
        text = args.get("text")
        if not isinstance(text, str):
            return {"ok": False, "error": "missing string argument: text"}
        words = text.split()
        return {"ok": True, "result": {"words": len(words), "chars": len(text)}}
    return {"ok": False, "error": f"unsupported operation: {op}"}


def main() -> None:
    line = sys.stdin.readline()
    if not line.strip():
        print(json.dumps({"ok": False, "error": "empty request"}))
        return
    try:
        req = json.loads(line)
    except json.JSONDecodeError as exc:
        print(json.dumps({"ok": False, "error": f"invalid json: {exc}"}))
        return
    print(json.dumps(handle(req)))


if __name__ == "__main__":
    main()

"""Tripwires for new network or inference dependencies outside reviewed modules."""

import ast
from pathlib import Path


def test_network_and_inference_imports_are_confined() -> None:
    package = Path(__file__).parents[1] / "netra"
    restricted = {
        "socket",
        "http",
        "urllib",
        "httpx",
        "requests",
        "aiohttp",
        "openai",
        "anthropic",
        "litellm",
        "groq",
        "google",
        "ollama",
        "llama_cpp",
        "boto3",
        "subprocess",
    }
    approved = {
        "tools/health.py": {"socket"},
        "tools/dns.py": {"socket"},
        "tools/connectivity.py": {"httpx", "socket"},
        "tools/adapters/base.py": {"subprocess"},
        "telegram.py": {"httpx"},
        "llm/providers/transport.py": {"httpx"},
        "tools/passive.py": {"subprocess"},
        "llm/worker.py": {"llama_cpp"},
    }
    for path in package.rglob("*.py"):
        source = path.read_text()
        relative = path.relative_to(package).as_posix()
        for node in ast.walk(ast.parse(source)):
            if isinstance(node, ast.Import):
                modules = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                modules = [node.module or ""]
            elif (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id in {"import_module", "__import__"}
            ):
                assert isinstance(node.args[0], ast.Constant)
                modules = [str(node.args[0].value)]
            else:
                continue
            roots = {module.split(".")[0] for module in modules}
            assert not (roots & restricted) - approved.get(relative, set()), relative
            if relative not in {
                "llm/worker.py",
                "llm/gateway.py",
                "llm/local.py",
                "llm/providers/llama_local.py",
            }:
                assert not any(module.startswith("netra.llm.local") for module in modules)
                if isinstance(node, ast.ImportFrom) and node.module == "netra.llm":
                    assert "local" not in {alias.name for alias in node.names}

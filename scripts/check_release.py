"""Build and exercise a wheel without provider access. Run from the project root."""

import json
import os
import subprocess
import tempfile
import zipfile
from pathlib import Path


def main() -> None:
    root = Path(__file__).resolve().parents[1]
    env = {"PATH": os.environ["PATH"], "UV_CACHE_DIR": str(root / ".uv-cache"), "UV_OFFLINE": "1"}
    with tempfile.TemporaryDirectory(prefix="netra-check-") as tmp:
        folder = Path(tmp)

        def run(*args: str, cwd: Path = folder) -> str:
            return subprocess.check_output(args, cwd=cwd, text=True, env=env)

        run("uv", "build", "--wheel", "--out-dir", str(folder), "--python", "3.12", cwd=root)
        (wheel,) = folder.glob("netra-*.whl")
        with zipfile.ZipFile(wheel) as archive:
            files = archive.namelist()
            assert all(name.startswith(("netra/", "netra-")) for name in files)
            assert all(
                not name.endswith((".gguf", ".sqlite3", ".env"))
                and not name.startswith(("tests/", ".uv-cache/", ".netra/"))
                for name in files
            )
            assert "netra/static/index.html" in files
            assert "netra/database/alembic/env.py" in files
            assert "netra/database/alembic/versions/0001_phase6_initial.py" in files
            assert any(name.endswith(".js") for name in files)
            assert any(name.endswith(".woff2") for name in files)

        # Use the exact wheels from uv.lock, even when cached registry metadata
        # is incomplete for a platform-specific package.
        env["UV_PROJECT_ENVIRONMENT"] = str(folder / ".venv")
        run(
            "uv",
            "sync",
            "--locked",
            "--no-install-project",
            "--no-dev",
            "--python",
            "3.12",
            cwd=root,
        )
        run("uv", "pip", "install", "--no-deps", "--python", ".venv/bin/python", str(wheel))
        run("uv", "pip", "check", "--python", ".venv/bin/python")
        cli = ".venv/bin/netra"
        status = json.loads(run(cli, "status"))
        assert status["max_api_spend_usd"] == "0.00"
        assert status["default_engine"] == "python"
        assert status["paid_fallback"] is status["hosted_inference"] is False

        m2_status = json.loads(
            run(cli, "--config", str(root / "config" / "netra.m2.toml"), "status")
        )
        assert m2_status["max_api_spend_usd"] == "0.00"
        assert m2_status["paid_fallback"] is False

        result = json.loads(run(cli, "simulate", "dns_failure"))
        assert result["observations"]["simulated"]
        key = result["observations"]["investigation_id"]
        assert json.loads(run(cli, "report", key)) == result
        assert json.loads(run(cli, "history", "DNS"))[0]["id"] == key

        auto_sim = json.loads(run(cli, "simulate", "--autonomous", "dns_failure"))
        assert auto_sim["simulated"] is True
        assert auto_sim["state"] == "completed"

        eval_report = json.loads(run(cli, "evaluate", "--held-out"))
        assert eval_report["split"] == "held_out"
        assert eval_report["failures"] == 0

        providers = json.loads(run(cli, "providers"))
        assert providers["python"]["available"] is True
        assert isinstance(json.loads(run(cli, "incidents")), list)
        assert isinstance(json.loads(run(cli, "audit")), list)

        suite_out = json.loads(
            run(
                ".venv/bin/python",
                "-c",
                "import asyncio, json; from pathlib import Path; "
                "from netra.simulations import AutonomousSimulationRunner as Runner; "
                "s = asyncio.run(Runner(data_dir=Path('.netra/simtest')).run_all()); "
                "print(json.dumps({'total': s.total, 'passed': s.passed, 'failed': s.failed}))",
            )
        )
        assert suite_out == {"total": 14, "passed": 14, "failed": 0}
        print(f"{wheel.name} passed clean offline install, assets, cost, CLI, & 14 scenarios")


if __name__ == "__main__":
    main()

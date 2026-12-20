"""CLI entry point preserving netra.__main__.arguments and netra.__main__.run."""

from netra.cli import arguments, main, run, run_service

__all__ = ["arguments", "main", "run", "run_service"]

if __name__ == "__main__":
    main()

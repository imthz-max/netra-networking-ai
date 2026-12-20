"""Persistence helper for evaluation outputs."""

from pathlib import Path

from netra.evaluation.metrics import CapabilityReport, Evaluation


def append_evaluation(
    data_dir: Path,
    report: Evaluation | CapabilityReport,
    *,
    filename: str = "evaluations.jsonl",
) -> None:
    data_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (data_dir / filename).open("a", encoding="utf-8") as handle:
        handle.write(report.model_dump_json() + "\n")

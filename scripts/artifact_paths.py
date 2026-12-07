"""Shared archive and output locations for the reproduction commands."""

from argparse import ArgumentParser
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
ARCHIVE = ROOT / "results"
REPRODUCED = ROOT / "reproduced"


def output_parser(description: str, run_name: str) -> ArgumentParser:
    parser = ArgumentParser(description=description)
    parser.add_argument(
        "--out-dir", type=Path, default=REPRODUCED / run_name,
        help=f"output directory (default: reproduced/{run_name})",
    )
    return parser


def prepare_output(path: Path, parser: ArgumentParser) -> Path:
    if not __debug__:
        parser.error("run with standard Python assertions enabled")
    output = path.resolve()
    archive = ARCHIVE.resolve()
    if output == archive or archive in output.parents:
        parser.error("choose an output directory outside the read-only results/ archive")
    output.mkdir(parents=True, exist_ok=True)
    return output

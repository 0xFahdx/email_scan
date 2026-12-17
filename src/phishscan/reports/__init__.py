"""Report outputs: HTML, text, JSON/CSV files and the console summary."""

from .console import print_result
from .writer import write_reports

__all__ = ["print_result", "write_reports"]

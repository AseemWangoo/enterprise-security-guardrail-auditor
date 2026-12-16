"""IaC parsers. Every parser returns the same normalised Resource model."""

from __future__ import annotations

from guardrail_auditor.parsers.cloudformation import parse_cloudformation
from guardrail_auditor.parsers.models import ParseError, Resource, SourceFormat
from guardrail_auditor.parsers.terraform import parse_terraform

TERRAFORM_EXTENSIONS = (".tf", ".tf.json")
CLOUDFORMATION_EXTENSIONS = (".yaml", ".yml", ".json", ".template")
SUPPORTED_EXTENSIONS = TERRAFORM_EXTENSIONS + CLOUDFORMATION_EXTENSIONS


def detect_format(filename: str) -> SourceFormat:
    lower = filename.lower()
    if lower.endswith(TERRAFORM_EXTENSIONS):  # ".tf.json" is checked before plain ".json"
        return "terraform"
    if lower.endswith(CLOUDFORMATION_EXTENSIONS):
        return "cloudformation"
    raise ParseError(
        f"{filename}: unsupported file type (expected one of {', '.join(SUPPORTED_EXTENSIONS)})"
    )


def parse_file(filename: str, content: str) -> tuple[SourceFormat, list[Resource]]:
    fmt = detect_format(filename)
    if fmt == "terraform":
        return fmt, parse_terraform(content, filename)
    return fmt, parse_cloudformation(content, filename)


__all__ = [
    "ParseError",
    "Resource",
    "SourceFormat",
    "detect_format",
    "parse_cloudformation",
    "parse_file",
    "parse_terraform",
]

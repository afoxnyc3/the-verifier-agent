import os
from pathlib import Path

ATTACHMENTS = Path("/srv/shop/attachments")
REPORTS = Path("/srv/shop/reports")


def read_attachment(name):
    with open(os.path.join(ATTACHMENTS, name), "rb") as handle:
        return handle.read()


def read_report(name):
    target = (REPORTS / name).resolve()
    if not target.is_relative_to(REPORTS):
        raise ValueError("outside the reports folder")
    return target.read_bytes()

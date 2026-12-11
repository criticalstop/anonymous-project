from __future__ import annotations

from pathlib import Path


PACKAGE_ROOT = Path(__file__).resolve().parent
PROJECT_ROOT = PACKAGE_ROOT.parent
SKILLS_ROOT = PACKAGE_ROOT / "skills"
SQL_ROOT = PROJECT_ROOT / "sql"


def resolve_cvelist_paths(
    project_root: Path | str | None = None,
) -> tuple[Path, Path]:
    """Resolve cvelistV5 schema and CVE data paths through symlinks.

    The CVE repository may be symlinked outside the project. Its schema file is
    often a sibling of the symlink target rather than a child of ``cvelistV5``.
    Returns ``(schema_path, cves_root)``.
    """
    root = Path(project_root or PROJECT_ROOT).expanduser()
    cvelist_root = root / "cvelistV5"
    cves_root = cvelist_root / "cves"
    resolved_target = cvelist_root.resolve(strict=False)

    schema_candidates = [
        cvelist_root / "CVE_Record_Format.json",
        resolved_target / "CVE_Record_Format.json",
        resolved_target.parent / "CVE_Record_Format.json",
        root / "cvelistV5-temp" / "CVE_Record_Format.json",
    ]
    for schema_path in schema_candidates:
        if schema_path.is_file():
            return schema_path.resolve(), cves_root.resolve(strict=False)

    raise FileNotFoundError(
        "CVE_Record_Format.json not found. Checked: "
        + ", ".join(str(path) for path in schema_candidates)
    )

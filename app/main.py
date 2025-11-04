from fastapi import FastAPI
from pydantic import BaseModel
from typing import List, Dict, Optional, Any
import re

app = FastAPI(
    title="ABAP Modernization Rule — Replace DELETE ADJACENT DUPLICATES",
    version="1.0"
)

# --- Rule description ---
RULE_DESC_DELETE_ADJ = (
    "Smarttool detects SELECT INTO/APPENDING itab followed by DELETE ADJACENT DUPLICATES. "
    "Replace with SELECT DISTINCT and remove the DELETE statement."
)

# --- Models ---
class Finding(BaseModel):
    pgm_name: Optional[str] = None
    inc_name: Optional[str] = None
    type: Optional[str] = None
    name: Optional[str] = None
    start_line: Optional[int] = None
    end_line: Optional[int] = None
    issue_type: Optional[str] = None
    severity: Optional[str] = None
    line: Optional[int] = None
    message: Optional[str] = None
    suggestion: Optional[str] = None
    snippet: Optional[str] = None
    meta: Optional[Dict[str, Any]] = None


class Unit(BaseModel):
    pgm_name: str
    inc_name: str
    type: str
    name: Optional[str] = ""
    start_line: Optional[int] = 0
    end_line: Optional[int] = 0
    code: Optional[str] = ""
    modernize_findings: Optional[List[Finding]] = None


# --- Regex pattern to detect DELETE ADJACENT DUPLICATES after SELECT INTO/APPENDING ---
DELETE_ADJ_DUP_RE = re.compile(
    r"""
    (?P<select_stmt>^\s*SELECT\s+.*?\s+(?:INTO|APPENDING)\s+TABLE\s+(?P<itab>\w+).*)  # SELECT statement
    (?:\s*".*?\n|\s*\n)*                                                               # optional comments/blank lines
    ^\s*DELETE\s+ADJACENT\s+DUPLICATES\s+FROM\s+(?P=itab)\b                            # DELETE ADJACENT DUPLICATES
    """,
    re.IGNORECASE | re.MULTILINE | re.VERBOSE | re.DOTALL
)


# --- Utility functions ---
def line_of_offset(text: str, off: int) -> int:
    return text.count("\n", 0, off) + 1

def snippet_at(text: str, start: int, end: int) -> str:
    s = max(0, start - 60)
    e = min(len(text), end + 60)
    return text[s:e].replace("\n", "\\n")


# --- Suggestion builder ---
def build_delete_adjacent_suggestion(select_stmt: str, itab: str) -> str:
    return (
        f"Replace SELECT into {itab} followed by DELETE ADJACENT DUPLICATES with "
        f"SELECT DISTINCT into {itab} and remove the DELETE statement. "
        f"This ensures duplicate rows are avoided in the SELECT itself."
    )


# --- Core scanning logic ---
def scan_unit(unit: Unit) -> Dict[str, Any]:
    src = unit.code or ""
    findings: List[Dict[str, Any]] = []

    # Detect DELETE ADJACENT DUPLICATES anti-pattern
    for m in DELETE_ADJ_DUP_RE.finditer(src):
        itab = m.group("itab")
        stmt_text = m.group("select_stmt")
        suggestion = build_delete_adjacent_suggestion(stmt_text, itab)

        findings.append({
            "pgm_name": unit.pgm_name,
            "inc_name": unit.inc_name,
            "type": unit.type,
            "name": unit.name,
            "start_line": unit.start_line,
            "end_line": unit.end_line,
            "issue_type": "Replace_DELETE_ADJ_DUP_WITH_SELECT_DISTINCT",
            "severity": "warning",
            "line": line_of_offset(src, m.start()),
            "message": f"DELETE ADJACENT DUPLICATES after SELECT into {itab} detected. Use SELECT DISTINCT instead.",
            "suggestion": suggestion,
            "snippet": snippet_at(src, m.start(), m.end()),
            "meta": {
                "rule": 629,
                "original_statement": stmt_text.strip(),
                "replacement_method": "SELECT DISTINCT",
                "note": RULE_DESC_DELETE_ADJ,
            },
        })

    obj = unit.model_dump()
    obj["modernize_findings"] = findings
    return obj


# --- API Endpoints ---
@app.post("/remediate-array")
async def scan_delete_adjacent(units: List[Unit]):
    results = []
    for u in units:
        res = scan_unit(u)
        if res["modernize_findings"]:
            results.append(res)
    return results

@app.get("/health")
async def health():
    return {"ok": True, "rule": "Replace_DELETE_ADJ_DUP_WITH_SELECT_DISTINCT"}

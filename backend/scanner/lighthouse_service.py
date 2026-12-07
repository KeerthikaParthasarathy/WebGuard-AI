import json
import shutil
import subprocess
import tempfile
from pathlib import Path

from .url_security import UnsafeURLError, safe_request, validate_public_url


def _lighthouse_command(url, report_path):
    """Build an argv list without invoking a shell (including on Windows)."""
    executable = shutil.which("lighthouse") or shutil.which("lighthouse.cmd")
    if not executable:
        raise FileNotFoundError("Lighthouse executable not found. Check npm installation.")

    args = [
        url,
        "--only-categories=performance,accessibility",
        "--output=json",
        f"--output-path={report_path}",
        "--chrome-flags=--headless",
    ]

    if Path(executable).suffix.lower() in {".cmd", ".bat"}:
        node = shutil.which("node")
        if not node:
            raise FileNotFoundError("Node.js executable not found for Lighthouse.")
        shim_dir = Path(executable).parent
        candidates = (
            shim_dir / "node_modules" / "lighthouse" / "cli" / "index.js",
            shim_dir.parent / "node_modules" / "lighthouse" / "cli" / "index.js",
            shim_dir.parent / "lighthouse" / "cli" / "index.js",
            shim_dir.parent.parent / "lighthouse" / "cli" / "index.js",
        )
        cli_path = next((candidate for candidate in candidates if candidate.is_file()), None)
        if cli_path is None:
            raise FileNotFoundError("Could not locate Lighthouse JavaScript CLI entry point.")
        return [node, str(cli_path), *args]

    return [executable, *args]


def run_lighthouse(url):
    try:
        safe_url, _ = validate_public_url(url)
        # Resolve redirects with the same guarded request path used by the scanner.
        preflight = safe_request(safe_url, read_body=False)
        final_url = preflight.url
        preflight.close()

        with tempfile.TemporaryDirectory() as temp_dir:
            report_path = Path(temp_dir) / "report.json"
            command = _lighthouse_command(final_url, report_path)
            result = subprocess.run(
                command,
                shell=False,
                capture_output=True,
                text=True,
                timeout=180,
                check=False,
            )

            if result.returncode != 0:
                return {
                    "error": "Lighthouse analysis failed.",
                    "details": (result.stderr or result.stdout or "")[-2000:],
                }
            if not report_path.is_file():
                return {"error": "Lighthouse did not generate a report."}

            metrics = extract_lighthouse_metrics(report_path)
            if "error" in metrics:
                return metrics
            if metrics.get("performance_score") is None:
                return {"error": "Lighthouse report did not include a performance score."}
            return metrics
    except UnsafeURLError as error:
        return {"error": str(error)}
    except FileNotFoundError as error:
        return {"error": str(error)}
    except subprocess.TimeoutExpired:
        return {"error": "Lighthouse analysis timed out."}
    except Exception as error:
        return {"error": str(error)}


def extract_lighthouse_metrics(report_path):
    try:
        with open(report_path, "r", encoding="utf-8") as file:
            report = json.load(file)

        categories = report.get("categories", {})
        categories = categories if isinstance(categories, dict) else {}
        audits = report.get("audits", {})
        audits = audits if isinstance(audits, dict) else {}
        performance = categories.get("performance", {})
        performance = performance if isinstance(performance, dict) else {}
        score = performance.get("score")
        if not isinstance(score, (int, float)):
            return {"error": "Lighthouse report did not include a performance score."}

        accessibility = extract_accessibility_results(categories, audits)
        return {
            "performance_score": round(score * 100),
            "first_contentful_paint": _audit_display_value(audits, "first-contentful-paint"),
            "largest_contentful_paint": _audit_display_value(audits, "largest-contentful-paint"),
            "speed_index": _audit_display_value(audits, "speed-index"),
            "total_blocking_time": _audit_display_value(audits, "total-blocking-time"),
            "cumulative_layout_shift": _audit_display_value(audits, "cumulative-layout-shift"),
            "accessibility": accessibility,
        }
    except (FileNotFoundError, json.JSONDecodeError) as error:
        return {"error": str(error)}


def _audit_display_value(audits, audit_id):
    audit = audits.get(audit_id)
    return audit.get("displayValue") if isinstance(audit, dict) else None


def extract_accessibility_results(categories, audits):
    """Extract accessibility failures; priority reflects audit weight, not Lighthouse severity."""
    category = categories.get("accessibility") if isinstance(categories, dict) else None
    if not isinstance(category, dict):
        return {"error": "Lighthouse report did not include accessibility data."}

    score = category.get("score")
    if not isinstance(score, (int, float)) or isinstance(score, bool):
        return {"error": "Lighthouse accessibility score is unavailable."}

    audit_refs = category.get("auditRefs")
    if not isinstance(audit_refs, list) or not isinstance(audits, dict):
        return {
            "accessibility_score": round(score * 100),
            "issues": [],
            "issue_counts": {"total": 0, "high": 0, "medium": 0, "low": 0},
            "error": "Lighthouse accessibility audit details are malformed or unavailable.",
        }

    issues = []
    for reference in audit_refs:
        if not isinstance(reference, dict):
            continue
        audit_id = reference.get("id")
        audit = audits.get(audit_id) if isinstance(audit_id, str) else None
        audit_score = audit.get("score") if isinstance(audit, dict) else None
        if (
            not isinstance(audit_score, (int, float))
            or isinstance(audit_score, bool)
            or audit_score >= 1
        ):
            continue
        weight = reference.get("weight")
        weight = weight if isinstance(weight, (int, float)) and not isinstance(weight, bool) else 0
        # Product priority bands based on Lighthouse audit category weight:
        # high >= 10, medium >= 5, and low < 5. These are not Lighthouse severity labels.
        priority = "high" if weight >= 10 else "medium" if weight >= 5 else "low"
        issues.append({
            "id": audit_id,
            "title": audit.get("title") or audit_id,
            "description": audit.get("description") or "No description provided by Lighthouse.",
            "priority": priority,
            "weight": weight,
            "display_value": audit.get("displayValue"),
            "details": audit.get("details") if isinstance(audit.get("details"), dict) else {},
        })

    issue_counts = {"total": len(issues), "high": 0, "medium": 0, "low": 0}
    for issue in issues:
        issue_counts[issue["priority"]] += 1
    return {
        "accessibility_score": round(score * 100),
        "issues": issues,
        "issue_counts": issue_counts,
        "priority_note": "Priority is derived from Lighthouse audit category weight (high ≥10, medium ≥5, low <5); it is not an official Lighthouse severity classification.",
    }

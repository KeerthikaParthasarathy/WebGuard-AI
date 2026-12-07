"""Bounded analytics calculations over persisted ScanReport records."""

from collections import defaultdict
from datetime import date, datetime, time, timedelta

from django.utils import timezone

from .services import SEO_HEALTH_CHECKS, calculate_overall_health


CATEGORY_NAMES = ("performance", "seo", "accessibility", "security")
MAX_ANALYTICS_DAYS = 366
DEFAULT_ANALYTICS_DAYS = 90
ATTENTION_SCORE_THRESHOLD = 80


def parse_analytics_filters(params, *, today=None):
    """Parse and validate analytics query parameters without silently widening dates."""
    today = today or timezone.localdate()
    raw_start = params.get("start_date")
    raw_end = params.get("end_date")
    try:
        start_date = date.fromisoformat(raw_start) if raw_start else None
        end_date = date.fromisoformat(raw_end) if raw_end else None
    except (TypeError, ValueError) as error:
        raise ValueError("Dates must use YYYY-MM-DD format.") from error

    if start_date is None and end_date is None:
        end_date = today
        start_date = end_date - timedelta(days=DEFAULT_ANALYTICS_DAYS - 1)
    elif start_date is None:
        start_date = end_date - timedelta(days=DEFAULT_ANALYTICS_DAYS - 1)
    elif end_date is None:
        end_date = today

    if start_date > end_date:
        raise ValueError("start_date must be on or before end_date.")
    if (end_date - start_date).days + 1 > MAX_ANALYTICS_DAYS:
        raise ValueError("Date ranges cannot exceed one year (366 days).")

    domain = (params.get("domain") or "").strip()
    if len(domain) > 255:
        raise ValueError("Domain is too long.")

    bucket = (params.get("bucket") or "day").strip().lower()
    if bucket not in {"day", "week"}:
        raise ValueError("bucket must be 'day' or 'week'.")

    raw_categories = params.get("categories")
    if raw_categories is None:
        categories = list(CATEGORY_NAMES)
    else:
        categories = list(dict.fromkeys(
            item.strip().lower() for item in raw_categories.split(",") if item.strip()
        ))
        unknown = sorted(set(categories) - set(CATEGORY_NAMES))
        if unknown:
            raise ValueError(f"Unknown categories: {', '.join(unknown)}.")

    return {
        "start_date": start_date,
        "end_date": end_date,
        "domain": domain,
        "bucket": bucket,
        "categories": categories,
    }


def derive_scan_status(
    availability_results,
    performance_results,
    seo_results,
    broken_links_results,
    accessibility_results,
    security_results,
):
    """Keep analytics status counts consistent with ScanReportSerializer."""
    results = {
        "availability": availability_results,
        "performance": performance_results,
        "seo": seo_results,
        "broken_links": broken_links_results,
        "accessibility": accessibility_results,
        "security": security_results,
    }
    errors = {
        name: result.get("error")
        for name, result in results.items()
        if isinstance(result, dict) and isinstance(result.get("error"), str) and result["error"].strip()
    }
    failed_core = sum(name in errors for name in ("performance", "seo", "broken_links"))
    if failed_core == 3:
        return "failed"
    if errors:
        return "partial"
    has_core_data = all(isinstance(results[name], dict) and bool(results[name]) for name in ("performance", "seo", "broken_links"))
    has_availability = isinstance(availability_results, dict) and bool(availability_results)
    return "complete" if has_core_data and has_availability else "unknown"


def calculate_report_analytics(rows, *, filters, domains):
    """Aggregate report rows once each; category scores never substitute missing values with 0."""
    bucket_data = {}
    category_values = {name: [] for name in CATEGORY_NAMES}
    all_health_scores = []
    performance_scores = []
    total_issues = 0
    reports = 0
    seen_report_ids = set()
    status_distribution = {"complete": 0, "partial": 0, "failed": 0, "unknown": 0}
    latest = None

    for row in rows:
        report_id = row.get("id")
        if report_id is not None:
            if report_id in seen_report_ids:
                continue
            seen_report_ids.add(report_id)
        reports += 1
        latest = row
        performance_results = _as_dict(row.get("performance_results"))
        seo_results = _as_dict(row.get("seo_results"))
        accessibility_results = _as_dict(row.get("accessibility_results"))
        security_results = _as_dict(row.get("security_results"))
        broken_links_results = _as_dict(row.get("broken_links_results"))
        availability_results = _as_dict(row.get("availability_results"))
        performance_score = _score(performance_results.get("performance_score"))
        if performance_score is None:
            performance_score = _score(row.get("performance_score"))

        health = calculate_overall_health(
            performance_results=performance_results,
            performance_score=row.get("performance_score"),
            seo_results=seo_results,
            accessibility_results=accessibility_results,
            security_results=security_results,
        )
        health_score = health["overall_score"]
        if health_score is not None:
            all_health_scores.append(health_score)
        if performance_score is not None:
            performance_scores.append(performance_score)

        scores = {
            name: health["category_scores"][name]["score"]
            for name in CATEGORY_NAMES
        }
        for name, value in scores.items():
            if value is not None:
                category_values[name].append({
                    "report_id": row.get("id"),
                    "scanned_at": row.get("scanned_at"),
                    "score": value,
                })

        report_status = derive_scan_status(
            availability_results,
            performance_results,
            seo_results,
            broken_links_results,
            accessibility_results,
            security_results,
        )
        status_distribution[report_status] += 1
        issue_total = _count_report_issues(
            seo_results, accessibility_results, security_results, broken_links_results
        )
        total_issues += issue_total

        timestamp = row.get("scanned_at")
        if timestamp is None:
            continue
        bucket_date = timestamp.date() if isinstance(timestamp, datetime) else timestamp
        if filters["bucket"] == "week":
            bucket_date = bucket_date - timedelta(days=bucket_date.weekday())
        key = bucket_date.isoformat()
        bucket = bucket_data.setdefault(key, {
            "bucket": key,
            "report_count": 0,
            "status_counts": {"complete": 0, "partial": 0, "failed": 0, "unknown": 0},
            "health_scores": [],
            "category_scores": {name: [] for name in CATEGORY_NAMES},
        })
        bucket["report_count"] += 1
        bucket["status_counts"][report_status] += 1
        if health_score is not None:
            bucket["health_scores"].append(health_score)
        for name, value in scores.items():
            if value is not None:
                bucket["category_scores"][name].append(value)

    trends = []
    scan_activity = []
    trend_value_counts = {"overall_health": 0, **{name: 0 for name in filters["categories"]}}
    for key in sorted(bucket_data):
        source = bucket_data[key]
        category_averages = {
            name: _mean(source["category_scores"][name]) if name in filters["categories"] else None
            for name in CATEGORY_NAMES
        }
        health_average = _mean(source["health_scores"])
        if health_average is not None:
            trend_value_counts["overall_health"] += 1
        for name in filters["categories"]:
            if category_averages[name] is not None:
                trend_value_counts[name] += 1
        trends.append({
            "bucket": key,
            "report_count": source["report_count"],
            "overall_health_score": health_average,
            "scores": category_averages,
            "score_counts": {
                name: len(source["category_scores"][name]) for name in CATEGORY_NAMES
            },
        })
        scan_activity.append({
            "bucket": key,
            "scan_count": source["report_count"],
            "status_counts": source["status_counts"],
        })

    comparisons = {}
    for name in CATEGORY_NAMES:
        values = category_values[name]
        first = values[0] if values else None
        last = values[-1] if values else None
        enough_data = len(values) >= 2
        change = last["score"] - first["score"] if enough_data else None
        direction = (
            "improvement" if change is not None and change > 0
            else "decline" if change is not None and change < 0
            else "no_change" if change is not None and change == 0
            else "insufficient_data"
        )
        comparisons[name] = {
            "score_count": len(values),
            "first_score": first["score"] if first else None,
            "first_scanned_at": _iso(first["scanned_at"]) if first else None,
            "latest_score": last["score"] if last else None,
            "latest_scanned_at": _iso(last["scanned_at"]) if last else None,
            "change": change,
            "direction": direction,
            "needs_attention": last["score"] < ATTENTION_SCORE_THRESHOLD if last else None,
        }

    trend_series_available = {name: count >= 2 for name, count in trend_value_counts.items()}
    latest_health = None
    latest_scanned_at = None
    latest_domain = None
    if latest is not None:
        latest_health = calculate_overall_health(
            performance_results=_as_dict(latest.get("performance_results")),
            performance_score=latest.get("performance_score"),
            seo_results=_as_dict(latest.get("seo_results")),
            accessibility_results=_as_dict(latest.get("accessibility_results")),
            security_results=_as_dict(latest.get("security_results")),
        )["overall_score"]
        latest_scanned_at = _iso(latest.get("scanned_at"))
        latest_domain = latest.get("domain")

    return {
        "filters": {
            "start_date": filters["start_date"].isoformat(),
            "end_date": filters["end_date"].isoformat(),
            "domain": filters["domain"] or None,
            "bucket": filters["bucket"],
            "categories": filters["categories"],
        },
        "domains": domains,
        "summary": {
            "total_scans": reports,
            "average_website_health_score": _mean(all_health_scores),
            "health_scores_included": len(all_health_scores),
            "latest_website_health_score": latest_health,
            "latest_scanned_at": latest_scanned_at,
            "latest_domain": latest_domain,
            "best_performance_score": max(performance_scores) if performance_scores else None,
            "performance_scores_included": len(performance_scores),
            "total_detected_issues": total_issues,
        },
        "trends": trends,
        "trend_series_available": trend_series_available,
        "category_comparisons": comparisons,
        "categories_needing_attention": [
            name for name, value in comparisons.items() if value["needs_attention"] is True
        ],
        "scan_activity": scan_activity,
        "status_distribution": status_distribution,
    }


def _count_report_issues(seo, accessibility, security, broken_links):
    seo_checks = _as_dict(seo.get("seo_checks"))
    seo_issues = sum(
        seo_checks.get(name) is False
        for name in SEO_HEALTH_CHECKS
    )
    accessibility_count = _nonnegative_int(
        _as_dict(accessibility.get("issue_counts")).get("total")
    )
    if accessibility_count is None:
        issues = accessibility.get("issues")
        accessibility_count = len(issues) if isinstance(issues, list) else 0
    security_count = _nonnegative_int(security.get("total_issues"))
    if security_count is None:
        issues = security.get("issues")
        security_count = len(issues) if isinstance(issues, list) else 0
    broken_count = _nonnegative_int(broken_links.get("broken_links_count")) or 0
    return seo_issues + accessibility_count + security_count + broken_count


def _score(value):
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not 0 <= value <= 100:
        return None
    return value


def _nonnegative_int(value):
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return None
    return value


def _as_dict(value):
    return value if isinstance(value, dict) else {}


def _mean(values):
    return int(sum(values) / len(values) + 0.5) if values else None


def _iso(value):
    return value.isoformat() if isinstance(value, (datetime, date)) else None

import time
import ssl
from datetime import datetime, timezone
from concurrent.futures import ThreadPoolExecutor, as_completed
from http.cookies import SimpleCookie
from urllib.parse import urljoin, urlsplit, urlunsplit

import requests
from bs4 import BeautifulSoup

from .url_security import MAX_RESPONSE_BYTES, UnsafeURLError, safe_request, validate_public_url


REQUEST_TIMEOUT = (5, 10)
MAX_LINKS = 50
MAX_WORKERS = 10

HEALTH_CATEGORY_NAMES = ("performance", "seo", "accessibility", "security")
HEALTH_BASE_WEIGHT_PERCENT = 25
SEO_HEALTH_CHECKS = (
    "title_present",
    "description_present",
    "h1_present",
    "canonical_present",
)
HEALTH_SCORE_FORMULA = (
    "Each category has an equal 25% base weight when all four scores are available. "
    "For partial reports, average only valid available category scores and renormalize "
    "their equal weights; missing categories are excluded, never treated as zero or as a pass. "
    "SEO score = passed checks / 4 × 100, and is available only when all four saved checks are booleans."
)


def calculate_overall_health(
    *,
    performance_results=None,
    performance_score=None,
    seo_results=None,
    accessibility_results=None,
    security_results=None,
):
    """Build an explainable overall score from analyzer results already saved on a report."""
    performance_results = performance_results if isinstance(performance_results, dict) else {}
    seo_results = seo_results if isinstance(seo_results, dict) else {}
    accessibility_results = accessibility_results if isinstance(accessibility_results, dict) else {}
    security_results = security_results if isinstance(security_results, dict) else {}

    saved_performance_score = performance_results.get("performance_score")
    if not _valid_health_score(saved_performance_score):
        saved_performance_score = performance_score
    category_scores = {
        "performance": saved_performance_score if _valid_health_score(saved_performance_score) else None,
        "seo": _seo_health_score(seo_results),
        "accessibility": _score_from_results(accessibility_results, "accessibility_score"),
        "security": _score_from_results(security_results, "security_score"),
    }
    unavailable_reasons = {
        "performance": "A valid Lighthouse performance score is unavailable.",
        "seo": "All four SEO checks must be present as boolean values.",
        "accessibility": "A valid Lighthouse accessibility score is unavailable.",
        "security": "A valid security score is unavailable because required checks are missing or incomplete.",
    }

    available_categories = [name for name in HEALTH_CATEGORY_NAMES if category_scores[name] is not None]
    available_count = len(available_categories)
    applied_weight = 100 / available_count if available_count else 0
    categories = {}
    for name in HEALTH_CATEGORY_NAMES:
        score = category_scores[name]
        categories[name] = {
            "score": score,
            "available": score is not None,
            "base_weight_percent": HEALTH_BASE_WEIGHT_PERCENT,
            "applied_weight_percent": round(applied_weight, 2) if score is not None else None,
            "contribution_points": round(score * applied_weight / 100, 2) if score is not None else None,
            "unavailable_reason": None if score is not None else unavailable_reasons[name],
        }

    overall_score = (
        int(sum(category_scores[name] for name in available_categories) / available_count + 0.5)
        if available_count
        else None
    )
    calculation_status = (
        "unavailable" if not available_count
        else "complete" if available_count == len(HEALTH_CATEGORY_NAMES)
        else "partial"
    )
    if overall_score is None:
        health_status = None
    elif overall_score >= 90:
        health_status = "Excellent"
    elif overall_score >= 75:
        health_status = "Good"
    elif overall_score >= 50:
        health_status = "Needs Improvement"
    else:
        health_status = "Poor"

    return {
        "overall_score": overall_score,
        "health_status": health_status,
        "calculation_status": calculation_status,
        "result_label": calculation_status.upper(),
        "categories_included": available_count,
        "categories_total": len(HEALTH_CATEGORY_NAMES),
        "category_scores": categories,
        "unavailable_categories": [
            {"category": name, "reason": unavailable_reasons[name]}
            for name in HEALTH_CATEGORY_NAMES if category_scores[name] is None
        ],
        "areas_needing_improvement": [
            {"category": name, "score": category_scores[name]}
            for name in available_categories if category_scores[name] < 80
        ],
        "formula": HEALTH_SCORE_FORMULA,
    }


def _valid_health_score(value):
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and 0 <= value <= 100
    )


def _score_from_results(results, key):
    score = results.get(key)
    return score if _valid_health_score(score) else None


def _seo_health_score(results):
    if results.get("error"):
        return None
    checks = results.get("seo_checks")
    if not isinstance(checks, dict) or any(
        not isinstance(checks.get(name), bool) for name in SEO_HEALTH_CHECKS
    ):
        return None
    return int(sum(checks[name] for name in SEO_HEALTH_CHECKS) / len(SEO_HEALTH_CHECKS) * 100 + 0.5)


def check_website_availability(url):
    start_time = time.perf_counter()
    try:
        response = safe_request(url, timeout=REQUEST_TIMEOUT, read_body=False)
        response_time = round((time.perf_counter() - start_time) * 1000, 2)
        result = {
            "url": url,
            "final_url": response.url,
            "is_accessible": True,
            "status_code": response.status_code,
            "response_time_ms": response_time,
            "content_type": response.headers.get("Content-Type"),
        }
        response.close()
        return result
    except (requests.exceptions.RequestException, UnsafeURLError) as error:
        return {
            "url": url,
            "is_accessible": False,
            "error": str(error) or "Website request failed.",
        }


def analyze_website_seo(url):
    try:
        response = safe_request(url, timeout=REQUEST_TIMEOUT, max_bytes=MAX_RESPONSE_BYTES)
        response.raise_for_status()
        soup = BeautifulSoup(response.text, "html.parser")

        title = soup.find("title")
        page_title = title.get_text(strip=True) if title else None
        description = soup.find("meta", attrs={"name": "description"})
        meta_description = description.get("content") if description else None
        h1 = soup.find("h1")
        h1_heading = h1.get_text(strip=True) if h1 else None
        images = soup.find_all("img")
        missing_alt = [img.get("src") for img in images if not img.has_attr("alt")]
        canonical = soup.find("link", rel="canonical")
        canonical_url = (
            urljoin(response.url, canonical.get("href"))
            if canonical and canonical.get("href")
            else None
        )
        robots = soup.find("meta", attrs={"name": "robots"})
        robots_content = robots.get("content") if robots else None

        return {
            "url": url,
            "page_title": page_title,
            "meta_description": meta_description,
            "h1_heading": h1_heading,
            "total_images": len(images),
            "images_missing_alt": len(missing_alt),
            "missing_alt_images": missing_alt,
            "canonical_url": canonical_url,
            "robots_meta": robots_content,
            "seo_checks": {
                "title_present": bool(page_title),
                "description_present": bool(meta_description),
                "h1_present": bool(h1_heading),
                "canonical_present": bool(canonical_url),
            },
        }
    except (requests.exceptions.RequestException, UnsafeURLError) as error:
        return {"url": url, "error": str(error) or "SEO page request failed."}


def detect_broken_links(url):
    try:
        response = safe_request(url, timeout=REQUEST_TIMEOUT, max_bytes=MAX_RESPONSE_BYTES)
        response.raise_for_status()
        soup = BeautifulSoup(response.text, "html.parser")
        links = soup.find_all("a", href=True)

        unique_urls = set()
        for link in links:
            absolute_url = urljoin(response.url, link.get("href"))
            parsed = urlsplit(absolute_url)
            if parsed.scheme.lower() in {"http", "https"} and parsed.hostname:
                unique_urls.add(absolute_url)

        urls_to_check = list(unique_urls)[:MAX_LINKS]

        def check_single_link(link_url):
            try:
                link_response = safe_request(
                    link_url,
                    timeout=REQUEST_TIMEOUT,
                    read_body=False,
                )
                status_code = link_response.status_code
                link_response.close()
                return {"url": link_url, "status_code": status_code, "is_broken": status_code >= 400}
            except (requests.exceptions.RequestException, UnsafeURLError) as error:
                return {
                    "url": link_url,
                    "status_code": None,
                    "is_broken": True,
                    "error": str(error) or "Link request failed.",
                }

        checked_links = []
        with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
            futures = [executor.submit(check_single_link, link) for link in urls_to_check]
            for future in as_completed(futures):
                checked_links.append(future.result())

        broken_links = [link for link in checked_links if link["is_broken"]]
        return {
            "website": url,
            "total_links_found": len(links),
            "unique_links_found": len(unique_urls),
            "unique_links_checked": len(checked_links),
            "links_limit": MAX_LINKS,
            "broken_links_count": len(broken_links),
            "broken_links": broken_links,
            "checked_links": checked_links,
        }
    except (requests.exceptions.RequestException, UnsafeURLError) as error:
        return {"website": url, "error": str(error) or "Link scan request failed."}


SECURITY_DEDUCTIONS = {
    "https_unavailable": 25,
    "invalid_certificate": 30,
    "certificate_expires_soon_high": 20,
    "certificate_expires_soon_medium": 12,
    "content_security_policy": 12,
    "strict_transport_security": 10,
    "x_content_type_options": 7,
    "x_frame_options": 7,
    "referrer_policy": 4,
    "cookie_secure": 10,
    "cookie_httponly": 6,
    "cookie_samesite": 4,
    "server_disclosure": 3,
    "powered_by_disclosure": 3,
}


def analyze_website_security(url):
    """Passively inspect HTTPS/TLS, response headers, cookies, and disclosure headers.

    Score formula: 100 minus the documented deductions for observed issues, clamped
    to 0..100. High/Medium/Low are WebGuard product priorities, not an official
    security classification. If a required check cannot be evaluated, score is null.
    """
    result = {
        "security_score": None,
        "total_issues": 0,
        "issue_counts": {"high": 0, "medium": 0, "low": 0},
        "issues": [],
        "ssl_certificate": {
            "https_available": None,
            "certificate_valid": None,
            "expiry_date": None,
            "days_until_expiry": None,
            "issuer": None,
            "subject": None,
            "checked_url": None,
        },
        "checks": {},
        "security_status": "unavailable",
        "error": None,
        "scoring_formula": (
            "Score = max(0, 100 - sum of deductions for observed issues). "
            "An unavailable required check makes the score unavailable; it is never counted as a pass."
        ),
        "deduction_rules": SECURITY_DEDUCTIONS,
        "priority_note": "High, Medium, and Low are WebGuard product priorities, not official security classifications.",
    }
    primary_response = None
    https_response = None
    try:
        safe_url, _ = validate_public_url(url)
        parsed = urlsplit(safe_url)
        if parsed.scheme.lower() == "https":
            https_url = safe_url
        else:
            hostname = parsed.hostname or ""
            netloc = f"[{hostname}]" if ":" in hostname else hostname
            if parsed.port == 443:
                netloc = f"{netloc}:443"
            https_url = urlunsplit(("https", netloc, parsed.path, parsed.query, ""))

        if parsed.scheme.lower() == "http":
            try:
                primary_response = safe_request(
                    safe_url, timeout=REQUEST_TIMEOUT, read_body=False
                )
            except (requests.exceptions.RequestException, UnsafeURLError) as error:
                result["checks"]["http_response"] = {"available": False}

        try:
            https_response = safe_request(
                https_url,
                timeout=REQUEST_TIMEOUT,
                read_body=False,
                capture_tls=True,
            )
            tls_metadata = getattr(https_response, "_webguard_tls", {})
            if tls_metadata.get("verified"):
                result["ssl_certificate"]["https_available"] = True
                result["ssl_certificate"]["certificate_valid"] = True
                result["ssl_certificate"]["checked_url"] = tls_metadata.get("url")
                certificate = tls_metadata.get("certificate")
                if isinstance(certificate, dict):
                    result["ssl_certificate"].update(_certificate_metadata(certificate))
            else:
                result["error"] = "HTTPS connected without verifiable TLS metadata."
        except (requests.exceptions.RequestException, UnsafeURLError) as error:
            message = str(error) or "HTTPS request failed."
            ssl_certificate = result["ssl_certificate"]
            if isinstance(error, requests.exceptions.SSLError):
                ssl_certificate["https_available"] = False
                if "CERTIFICATE_VERIFY_FAILED" in message.upper():
                    ssl_certificate["certificate_valid"] = False
                    result["checks"]["certificate_valid"] = False
                    _add_security_issue(
                        result,
                        "invalid_certificate",
                        "TLS certificate could not be validated",
                        "The HTTPS endpoint presented a certificate that failed system trust or hostname validation.",
                        "Install a trusted certificate whose names match the website, and renew it if it has expired.",
                        "High",
                    )
                else:
                    result["checks"]["certificate_valid"] = {
                        "available": False,
                        "reason": "TLS certificate validation could not be completed",
                    }
                    result["error"] = f"TLS verification could not be completed: {message}"
            elif isinstance(error, requests.exceptions.Timeout):
                result["error"] = f"HTTPS availability could not be determined: {message}"
            elif isinstance(error, UnsafeURLError):
                result["error"] = f"HTTPS probe was blocked by URL safety validation: {message}"
            else:
                # A refused or failed connection establishes that no verified HTTPS
                # response was available, but does not imply a certificate failure.
                ssl_certificate["https_available"] = False
                result["checks"]["certificate_valid"] = {"available": False, "reason": "HTTPS unavailable"}

        certificate_info = result["ssl_certificate"]
        if certificate_info["https_available"] is False and certificate_info["certificate_valid"] is not False:
            result["checks"]["certificate_valid"] = {"available": False, "reason": "HTTPS unavailable"}
        elif certificate_info["certificate_valid"] is True:
            if certificate_info["expiry_date"] is None:
                result["checks"]["certificate_expiry"] = {"available": False}
                result["error"] = result.get("error") or "TLS certificate expiry information is unavailable."
            else:
                remaining = certificate_info["days_until_expiry"]
                result["checks"]["certificate_expiry"] = {"available": True, "days_until_expiry": remaining}
                if remaining <= 7:
                    _add_security_issue(
                        result, "certificate_expires_soon_high", "SSL certificate expires soon",
                        f"The verified certificate expires in {remaining} day(s).",
                        "Renew the SSL certificate before its expiry date.", "High",
                    )
                elif remaining <= 30:
                    _add_security_issue(
                        result, "certificate_expires_soon_medium", "SSL certificate is nearing expiry",
                        f"The verified certificate expires in {remaining} days.",
                        "Schedule certificate renewal before the expiry date.", "Medium",
                    )

        security_response = https_response or primary_response
        headers_available = security_response is not None
        result["checks"]["http_headers"] = {"available": headers_available}
        if headers_available:
            _inspect_security_headers(result, security_response)
            _inspect_security_cookies(result, security_response)
        else:
            result["error"] = result.get("error") or "Security response headers and cookies are unavailable."

        _inspect_disclosure_headers(result, security_response)

        if result["error"]:
            result["security_status"] = "partial" if security_response or certificate_info["https_available"] is not None else "unavailable"
        else:
            result["security_status"] = "complete"

        # A score is emitted only when every applicable check was evaluated.
        certificate_complete = (
            (
                certificate_info["https_available"] is False
                and certificate_info["certificate_valid"] is None
                and result["checks"].get("certificate_valid", {}).get("reason") == "HTTPS unavailable"
            )
            or (
                certificate_info["certificate_valid"] is True
                and certificate_info["expiry_date"] is not None
            )
        )
        cookie_data_available = result["checks"].get("cookies", {}).get("available") is True
        disclosure_data_available = result["checks"].get("information_disclosure", {}).get("available") is True
        if headers_available and cookie_data_available and disclosure_data_available and certificate_info["https_available"] is not None and certificate_complete:
            deductions = sum(issue["deduction"] for issue in result["issues"])
            result["security_score"] = max(0, 100 - deductions)
        elif result["security_status"] == "complete":
            result["security_status"] = "partial"

        result["total_issues"] = len(result["issues"])
        for issue in result["issues"]:
            result["issue_counts"][issue["priority"].lower()] += 1
        return result
    except UnsafeURLError as error:
        result["error"] = str(error)
        return result
    finally:
        if https_response is not None:
            https_response.close()
        if primary_response is not None and primary_response is not https_response:
            primary_response.close()


def _certificate_metadata(certificate):
    expiry = None
    remaining = None
    not_after = certificate.get("notAfter")
    if isinstance(not_after, str):
        try:
            expiry_timestamp = ssl.cert_time_to_seconds(not_after)
            expiry_datetime = datetime.fromtimestamp(expiry_timestamp, tz=timezone.utc)
            expiry = expiry_datetime.isoformat().replace("+00:00", "Z")
            remaining = int((expiry_datetime - datetime.now(timezone.utc)).total_seconds() // 86400)
        except (OverflowError, ValueError):
            pass

    def format_name(value):
        if not isinstance(value, tuple):
            return None
        parts = [f"{key}={item}" for group in value if isinstance(group, tuple) for key, item in group if isinstance(key, str)]
        return ", ".join(parts) if parts else None

    return {
        "expiry_date": expiry,
        "days_until_expiry": remaining,
        "issuer": format_name(certificate.get("issuer")),
        "subject": format_name(certificate.get("subject")),
    }


def _header_values(response, header_name):
    headers = getattr(response, "headers", {})
    value = headers.get(header_name) if hasattr(headers, "get") else None
    return value.strip()[:1000] if isinstance(value, str) and value.strip() else None


def _add_security_issue(result, key, title, description, recommended_fix, priority):
    result["issues"].append({
        "id": key,
        "title": title,
        "description": description,
        "recommended_fix": recommended_fix,
        "priority": priority,
        "deduction": SECURITY_DEDUCTIONS[key],
    })


def _inspect_security_headers(result, response):
    is_https = urlsplit(getattr(response, "url", "")).scheme.lower() == "https"
    checks = {
        "content_security_policy": ("Content-Security-Policy", "Content Security Policy is missing", "Add a restrictive Content-Security-Policy that allows only the resources the site needs.", "Medium"),
        "strict_transport_security": ("Strict-Transport-Security", "Strict Transport Security is missing", "Send a Strict-Transport-Security header over HTTPS with an appropriate max-age; consider includeSubDomains after validating subdomains.", "Medium"),
        "x_content_type_options": ("X-Content-Type-Options", "X-Content-Type-Options is missing", "Set X-Content-Type-Options: nosniff.", "Medium"),
        "x_frame_options": ("X-Frame-Options", "X-Frame-Options is missing", "Set X-Frame-Options to DENY or SAMEORIGIN, or use frame-ancestors in Content-Security-Policy.", "Medium"),
        "referrer_policy": ("Referrer-Policy", "Referrer Policy is missing", "Set a Referrer-Policy such as strict-origin-when-cross-origin.", "Low"),
    }
    result["checks"]["security_headers"] = {}
    for key, (header, title, fix, priority) in checks.items():
        if key == "strict_transport_security" and not is_https:
            result["checks"][key] = {"available": False, "reason": "Response is not HTTPS"}
            continue
        value = _header_values(response, header)
        result["checks"][key] = {"available": True, "present": value is not None, "value": value}
        if value is None:
            _add_security_issue(result, key, title, f"The {header} response header was not present.", fix, priority)


def _inspect_security_cookies(result, response):
    raw_headers = getattr(getattr(response, "raw", None), "headers", None)
    getlist = getattr(raw_headers, "getlist", None)
    set_cookie_headers = getlist("Set-Cookie") if callable(getlist) else []
    if not set_cookie_headers:
        fallback = getattr(response, "headers", {}).get("Set-Cookie")
        if isinstance(fallback, str):
            set_cookie_headers = [fallback]
    result["checks"]["cookies"] = {"available": True, "cookies_checked": 0}
    cookie_checks = []
    if len(set_cookie_headers) > 50:
        result["checks"]["cookies"]["available"] = False
        result["error"] = "Cookie inspection was truncated after 50 Set-Cookie headers."
    for header in set_cookie_headers[:50]:
        if not isinstance(header, str):
            result["checks"]["cookies"]["available"] = False
            result["error"] = result.get("error") or "A Set-Cookie header could not be inspected."
            continue
        parsed_cookie = SimpleCookie()
        try:
            parsed_cookie.load(header)
        except Exception:
            result["checks"]["cookies"]["available"] = False
            result["error"] = result.get("error") or "A Set-Cookie header could not be parsed."
            continue
        if not parsed_cookie:
            result["checks"]["cookies"]["available"] = False
            result["error"] = result.get("error") or "A Set-Cookie header could not be parsed."
        for name, morsel in parsed_cookie.items():
            result["checks"]["cookies"]["cookies_checked"] += 1
            flags = {"secure": bool(morsel["secure"]), "httponly": bool(morsel["httponly"]), "samesite": morsel["samesite"] or None}
            cookie_checks.append({"name": name, **flags})
            if not flags["secure"]:
                _add_security_issue(result, "cookie_secure", f"Cookie {name} is missing the Secure flag", f"Cookie {name} can be sent over an unencrypted connection.", "Add the Secure attribute and serve the cookie only over HTTPS.", "High")
            if not flags["httponly"]:
                _add_security_issue(result, "cookie_httponly", f"Cookie {name} is missing the HttpOnly flag", f"Cookie {name} is accessible to client-side scripts.", "Add the HttpOnly attribute unless client-side access is required.", "Medium")
            if not flags["samesite"]:
                _add_security_issue(result, "cookie_samesite", f"Cookie {name} is missing the SameSite attribute", f"Cookie {name} does not declare a cross-site request policy.", "Set SameSite=Lax or Strict where the application flow permits.", "Low")
            elif flags["samesite"].lower() == "none" and not flags["secure"]:
                # The missing Secure finding already captures the actionable flaw.
                pass
    result["checks"]["cookies"]["items"] = cookie_checks


def _inspect_disclosure_headers(result, response):
    result["checks"]["information_disclosure"] = {"available": response is not None}
    if response is None:
        return
    for header, key, title in (
        ("Server", "server_disclosure", "Server header discloses software information"),
        ("X-Powered-By", "powered_by_disclosure", "X-Powered-By header discloses platform information"),
    ):
        value = _header_values(response, header)
        result["checks"]["information_disclosure"][header] = {"present": value is not None, "value": value}
        if value is not None:
            _add_security_issue(result, key, title, f"The response exposes {header}: {value}.", f"Remove or minimize the {header} response header at the web server or application layer.", "Low")

"""Safe, bounded outbound HTTP requests for website scans."""

import ipaddress
import socket
from urllib.parse import urljoin, urlsplit, urlunsplit

import requests


CONNECT_TIMEOUT_SECONDS = 5
READ_TIMEOUT_SECONDS = 10
MAX_RESPONSE_BYTES = 2 * 1024 * 1024
MAX_REDIRECTS = 5
USER_AGENT = "WebGuardAI/1.0 Website Health Analyzer"


class UnsafeURLError(ValueError):
    """Raised when a URL could reach a local or non-public network target."""


def validate_public_url(url):
    """Validate HTTP(S) URL syntax and reject non-public IP destinations."""
    if not isinstance(url, str) or not url or len(url) > 2048:
        raise UnsafeURLError("Please provide a valid public HTTP or HTTPS URL.")

    try:
        parsed = urlsplit(url)
        hostname = parsed.hostname
        port = parsed.port
    except ValueError as error:
        raise UnsafeURLError("Please provide a valid public HTTP or HTTPS URL.") from error

    if (
        parsed.scheme.lower() not in {"http", "https"}
        or not hostname
        or parsed.username is not None
        or parsed.password is not None
        or port not in {None, 80, 443}
        or any(ord(char) < 32 for char in url)
    ):
        raise UnsafeURLError("Please provide a valid public HTTP or HTTPS URL.")

    hostname = hostname.rstrip(".").lower()
    blocked_suffixes = (".localhost", ".local", ".internal", ".lan", ".home", ".corp", ".test", ".invalid", ".example")
    if (
        not hostname
        or hostname == "localhost"
        or hostname.endswith(blocked_suffixes)
        or ("." not in hostname and not _is_ip(hostname))
    ):
        raise UnsafeURLError("Local and internal hostnames are not allowed.")

    addresses = _resolve_addresses(hostname, port or (443 if parsed.scheme == "https" else 80))
    if not addresses or any(not address.is_global for address in addresses):
        raise UnsafeURLError("Private, reserved, and internal network addresses are not allowed.")

    # Normalize the hostname and remove fragments, which are not sent to servers.
    netloc = f"[{hostname}]" if ":" in hostname else hostname
    if port is not None:
        netloc = f"[{hostname}]:{port}" if ":" in hostname else f"{hostname}:{port}"
    normalized = urlunsplit((parsed.scheme.lower(), netloc, parsed.path or "/", parsed.query, ""))
    return normalized, addresses


def _is_ip(hostname):
    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        return False


def _resolve_addresses(hostname, port):
    try:
        literal = ipaddress.ip_address(hostname)
        return [literal]
    except ValueError:
        pass

    try:
        results = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError) as error:
        raise UnsafeURLError("The website hostname could not be resolved.") from error

    addresses = set()
    for result in results:
        try:
            addresses.add(ipaddress.ip_address(result[4][0].split("%", 1)[0]))
        except ValueError as error:
            raise UnsafeURLError("The website hostname resolved to an invalid address.") from error
    return addresses


def safe_request(
    url,
    *,
    timeout=None,
    max_bytes=MAX_RESPONSE_BYTES,
    read_body=True,
    headers=None,
    capture_tls=False,
):
    """GET a public URL, validating each redirect and bounding response data."""
    timeout = timeout or (CONNECT_TIMEOUT_SECONDS, READ_TIMEOUT_SECONDS)
    request_headers = {"User-Agent": USER_AGENT}
    if headers:
        request_headers.update(headers)

    session = requests.Session()
    # Ignore ambient proxy settings, which could route requests through internal services.
    session.trust_env = False
    current_url = url
    tls_metadata = {"verified": False, "url": None, "certificate": None}
    try:
        for redirect_count in range(MAX_REDIRECTS + 1):
            current_url, _ = validate_public_url(current_url)
            response = session.get(
                current_url,
                timeout=timeout,
                allow_redirects=False,
                headers=request_headers,
                stream=True,
            )

            if capture_tls and urlsplit(current_url).scheme.lower() == "https":
                # requests verifies the peer by default; a completed HTTPS response
                # therefore confirms a successful verified TLS handshake.
                tls_metadata["verified"] = True
                tls_metadata["url"] = current_url
                raw_connection = getattr(response.raw, "connection", None)
                tls_socket = getattr(raw_connection, "sock", None)
                if tls_socket is not None:
                    try:
                        certificate = tls_socket.getpeercert()
                        if isinstance(certificate, dict) and certificate:
                            tls_metadata["certificate"] = certificate
                    except (OSError, ValueError):
                        pass

            if response.is_redirect or response.is_permanent_redirect:
                location = response.headers.get("Location")
                response.close()
                if not location or redirect_count >= MAX_REDIRECTS:
                    raise UnsafeURLError("The website returned too many or invalid redirects.")
                current_url = urljoin(current_url, location)
                continue

            if read_body:
                content_length = response.headers.get("Content-Length")
                if content_length:
                    try:
                        declared_length = int(content_length)
                    except ValueError:
                        declared_length = None
                    if declared_length is not None and declared_length > max_bytes:
                        response.close()
                        raise UnsafeURLError("The website response exceeded the scan size limit.")

                body = bytearray()
                for chunk in response.iter_content(chunk_size=64 * 1024):
                    if not chunk:
                        continue
                    if len(body) + len(chunk) > max_bytes:
                        response.close()
                        raise UnsafeURLError("The website response exceeded the scan size limit.")
                    body.extend(chunk)
                response._content = bytes(body)
                response._content_consumed = True
            if capture_tls:
                response._webguard_tls = tls_metadata
            return response

        raise UnsafeURLError("The website returned too many redirects.")
    finally:
        session.close()

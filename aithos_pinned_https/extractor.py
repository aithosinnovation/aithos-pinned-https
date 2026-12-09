"""Standard-library public HTTPS extraction with DNS pinning and robots preflight."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from hashlib import sha256
from html.parser import HTMLParser
import http.client
import ipaddress
import math
import socket
import ssl
from threading import Lock, Timer
from time import perf_counter
from typing import Any, Callable
from urllib.parse import urljoin, urlsplit
from urllib.robotparser import RobotFileParser

DEFAULT_USER_AGENT = "Aithos-Pinned-HTTPS/0.1 (public read-only)"
DEFAULT_MAX_BYTES = 2_000_000
MAX_ROBOTS_BYTES = 200_000
BLOCKED_HOST_SUFFIXES = (".local", ".internal", ".localhost", ".arpa", ".lan", ".corp")
BLOCKED_HOSTS = frozenset({"localhost", "localhost.localdomain"})
REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
AUTH_OR_RATE_STATUSES = frozenset({401, 402, 403, 407, 429})
BLOCKED_IPV6_NETWORKS = tuple(map(ipaddress.IPv6Network, (
    "64:ff9b::/96", "64:ff9b:1::/48",  # NAT64
    "2001::/32", "2002::/16",  # Teredo and 6to4 transition addresses
    "3fff::/20", "5f00::/16",  # RFC 9637 documentation and RFC 9602 SRv6
)))


class PublicUrlError(ValueError):
    """Raised when a URL violates public-HTTPS or SSRF boundary rules."""


@dataclass(frozen=True)
class ValidatedEndpoint:
    """Normalized public HTTPS endpoint bound to validated global IP(s)."""

    url: str
    scheme: str
    host: str
    port: int
    is_ip_literal: bool
    validated_ips: tuple[str, ...]
    origin: tuple[str, str, int]
    authority: str
    robots_url: str
    request_target: str


@dataclass(frozen=True)
class ExtractionResult:
    """Structured extraction output with provenance and cost metadata."""

    requested_url: str
    final_url: str
    provider: str
    http_status: int
    content: str
    char_count: int
    est_tokens: int
    elapsed_ms: float
    raw_sha256: str
    observed_at_utc: str


@dataclass(frozen=True)
class _RawHttpResponse:
    status: int
    url: str
    headers: dict[str, str]
    body: bytes


def _default_resolver(host: str, port: int) -> list[str]:
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return [info[4][0] for info in infos if info[4]]


def _has_unsafe_url_chars(url: str) -> bool:
    return any(ord(ch) <= 0x20 or ord(ch) == 0x7F or ch == "\\" for ch in url)


def _normalize_ip_str(raw_ip: str) -> str:
    return raw_ip.split("%", 1)[0].strip()


def _is_global_ip(raw_ip: str) -> bool:
    if "%" in raw_ip:
        return False
    try:
        addr = ipaddress.ip_address(raw_ip.strip())
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address):
        if any(addr in net for net in BLOCKED_IPV6_NETWORKS):
            return False
        if addr.ipv4_mapped is not None and not _is_global_ip(str(addr.ipv4_mapped)):
            return False
    return (
        addr.is_global
        and not addr.is_multicast
        and not addr.is_private
        and not addr.is_loopback
        and not addr.is_link_local
        and not addr.is_reserved
        and not addr.is_unspecified
    )


def _format_authority(host: str, port: int, *, is_ip_literal: bool) -> str:
    rendered_host = f"[{host}]" if is_ip_literal and ":" in host else host
    return f"{rendered_host}:{port}" if port != 443 else rendered_host


def _coerce_origin(origin: tuple[str, str, int] | ValidatedEndpoint | str) -> tuple[str, str, int]:
    if isinstance(origin, ValidatedEndpoint):
        return origin.origin
    if isinstance(origin, tuple):
        if len(origin) != 3:
            raise PublicUrlError("origin tuple must be (scheme, host, port)")
        return (origin[0].lower(), origin[1].strip().lower().rstrip("."), int(origin[2]))
    parsed = urlsplit(f"https://{origin}" if "://" not in origin else origin)
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise PublicUrlError("origin hostname is required")
    return ("https", host, parsed.port or 443)


class PublicUrlGuard:
    """Validates public HTTPS URLs and blocks private/loopback/cross-origin targets."""

    def __init__(
        self,
        *,
        resolve_dns: bool = True,
        resolver: Callable[[str, int], list[str]] = _default_resolver,
        max_redirects: int = 3,
    ) -> None:
        self.resolve_dns = resolve_dns
        self.resolver = resolver
        self.max_redirects = max_redirects

    def _parse_base_url(self, url: str) -> tuple[str, int, bool, ipaddress.IPv4Address | ipaddress.IPv6Address | None, str]:
        if not isinstance(url, str) or not url or _has_unsafe_url_chars(url):
            raise PublicUrlError("URL contains empty or unsafe characters")
        parsed = urlsplit(url)
        if parsed.scheme.lower() != "https":
            raise PublicUrlError("only https:// URLs are permitted")
        if parsed.username is not None or parsed.password is not None:
            raise PublicUrlError("embedded URL credentials are forbidden")
        host = (parsed.hostname or "").strip().lower().rstrip(".")
        if not host:
            raise PublicUrlError("URL hostname is required")
        if host in BLOCKED_HOSTS or host.endswith(BLOCKED_HOST_SUFFIXES):
            raise PublicUrlError(f"blocked non-public host: {host}")
        try:
            port = parsed.port or 443
        except ValueError as exc:
            raise PublicUrlError(f"invalid URL port: {exc}") from exc
        if port < 1 or port > 65535:
            raise PublicUrlError(f"port out of range: {port}")

        try:
            ip_obj = ipaddress.ip_address(host)
            is_ip_literal = True
        except ValueError:
            ip_obj = None
            is_ip_literal = False

        if is_ip_literal and not _is_global_ip(host):
            raise PublicUrlError(f"blocked non-global IP literal: {host}")

        path = parsed.path or "/"
        request_target = f"{path}?{parsed.query}" if parsed.query else path
        return (str(ip_obj) if is_ip_literal and ip_obj is not None else host), port, is_ip_literal, ip_obj, request_target

    @staticmethod
    def _build_endpoint(
        url: str,
        host: str,
        port: int,
        is_ip_literal: bool,
        validated_ips: tuple[str, ...],
        request_target: str,
    ) -> ValidatedEndpoint:
        authority = _format_authority(host, port, is_ip_literal=is_ip_literal)
        return ValidatedEndpoint(
            url=url,
            scheme="https",
            host=host,
            port=port,
            is_ip_literal=is_ip_literal,
            validated_ips=validated_ips,
            origin=("https", host, port),
            authority=authority,
            robots_url=f"https://{authority}/robots.txt",
            request_target=request_target,
        )

    def validate_target(self, url: str) -> ValidatedEndpoint:
        """Validate public HTTPS URL and return normalized endpoint + pinned public IPs."""
        host, port, is_ip_literal, ip_obj, request_target = self._parse_base_url(url)
        validated_ips: tuple[str, ...] = ()
        if is_ip_literal:
            assert ip_obj is not None
            validated_ips = (str(ip_obj),)
        elif self.resolve_dns:
            try:
                raw_ips = self.resolver(host, port)
            except OSError as exc:
                raise PublicUrlError(f"DNS resolution failed for {host}: {exc}") from exc
            if not raw_ips:
                raise PublicUrlError(f"DNS returned no addresses for {host}")
            deduped: list[str] = []
            seen: set[str] = set()
            for raw_ip in raw_ips:
                clean = _normalize_ip_str(raw_ip)
                if not _is_global_ip(raw_ip):
                    raise PublicUrlError(f"host {host} resolved to non-global IP {raw_ip}")
                norm = str(ipaddress.ip_address(clean))
                if norm not in seen:
                    seen.add(norm)
                    deduped.append(norm)
            validated_ips = tuple(deduped)

        return self._build_endpoint(url, host, port, is_ip_literal, validated_ips, request_target)

    def bind_same_origin(self, anchor: ValidatedEndpoint, url: str) -> ValidatedEndpoint:
        """Validate URL syntax and enforce anchor's exact origin without re-resolving DNS."""
        host, port, is_ip_literal, _, request_target = self._parse_base_url(url)
        if ("https", host, port) != anchor.origin:
            raise PublicUrlError(f"cross-origin URL blocked: {anchor.origin} -> {('https', host, port)}")
        return self._build_endpoint(url, host, port, is_ip_literal, anchor.validated_ips, request_target)

    def validate(self, url: str) -> str:
        """Validate that a URL is public HTTPS without credentials or private IPs."""
        self.validate_target(url)
        return url

    def check_redirect(
        self,
        origin: tuple[str, str, int] | ValidatedEndpoint | str,
        new_url: str,
        hops: int,
        *,
        resolve_dns: bool = True,
    ) -> ValidatedEndpoint:
        """Reject cross-origin, cross-port, non-HTTPS, or excessive redirects."""
        if hops >= self.max_redirects:
            raise PublicUrlError("redirect limit exceeded")
        if not resolve_dns and isinstance(origin, ValidatedEndpoint):
            return self.bind_same_origin(origin, new_url)
        expected_origin = _coerce_origin(origin)
        target = self.validate_target(new_url)
        if target.origin != expected_origin:
            raise PublicUrlError(f"cross-origin redirect blocked: {expected_origin} -> {target.origin}")
        return target


def _seconds_left(end: float) -> float:
    seconds = end - perf_counter()
    if not math.isfinite(seconds) or seconds <= 0:
        raise TimeoutError("whole HTTP request deadline exceeded")
    return seconds


class _RequestDeadline:
    """Interrupt a socket when a whole HTTP hop outlives its wall-clock budget."""

    def __init__(self, seconds: float) -> None:
        if not math.isfinite(seconds) or seconds <= 0:
            raise ValueError("request timeout must be finite and positive")
        self.end = perf_counter() + seconds
        self.lock = Lock()
        self.socket: socket.socket | None = None
        self.timer = Timer(seconds, self._abort)
        self.timer.daemon = True

    def __enter__(self) -> _RequestDeadline:
        self.timer.start()
        return self

    def __exit__(self, *args: object) -> None:
        self.timer.cancel()

    def remaining(self) -> float:
        return _seconds_left(self.end)

    def track(self, sock: socket.socket) -> None:
        with self.lock:
            self.socket = sock
            self.remaining()

    def _abort(self) -> None:
        with self.lock:
            if self.socket is not None:
                try:
                    # Interrupt the file descriptor without mutating SSLSocket state.
                    socket.socket.shutdown(self.socket, socket.SHUT_RDWR)
                except OSError:
                    pass


class PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection bound to pre-validated public IPs with mandatory TLS verification."""

    def __init__(
        self,
        host: str,
        port: int = 443,
        *,
        pinned_ips: tuple[str, ...],
        timeout: float = 15.0,
        ssl_context: ssl.SSLContext | None = None,
        socket_factory: Callable[..., socket.socket] = socket.socket,
        deadline: _RequestDeadline | None = None,
    ) -> None:
        ctx = ssl_context if ssl_context is not None else ssl.create_default_context()
        if not ctx.check_hostname or ctx.verify_mode != ssl.CERT_REQUIRED:
            raise PublicUrlError("TLS hostname and certificate verification are mandatory")
        if not pinned_ips:
            raise PublicUrlError("cannot connect without validated pinned public IPs")
        for ip in pinned_ips:
            if not _is_global_ip(ip):
                raise PublicUrlError(f"refusing connection to non-global IP: {ip}")
        super().__init__(host, port=port, timeout=timeout, context=ctx)
        self.pinned_ips = pinned_ips
        self._socket_factory = socket_factory
        self._deadline = deadline

    def connect(self) -> None:
        last_err: OSError | None = None
        for ip in self.pinned_ips:
            if not _is_global_ip(ip):
                raise PublicUrlError(f"refusing connection to non-global IP: {ip}")
            addrinfos = socket.getaddrinfo(ip, self.port, 0, socket.SOCK_STREAM, 0, socket.AI_NUMERICHOST)
            for family, socktype, proto, _, sockaddr in addrinfos:
                raw_sock: socket.socket | None = None
                try:
                    raw_sock = self._socket_factory(family, socktype, proto)
                    if self._deadline is None:
                        raw_sock.settimeout(self.timeout)
                        raw_sock.connect(sockaddr)
                        self.sock = self._context.wrap_socket(raw_sock, server_hostname=self.host)
                    else:
                        self._deadline.track(raw_sock)
                        raw_sock.settimeout(self._deadline.remaining())
                        raw_sock.connect(sockaddr)
                        raw_sock = self._context.wrap_socket(
                            raw_sock, server_hostname=self.host, do_handshake_on_connect=False,
                        )
                        self._deadline.track(raw_sock)
                        raw_sock.settimeout(self._deadline.remaining())
                        raw_sock.do_handshake()
                        self.sock = raw_sock
                    return
                except OSError as exc:
                    if raw_sock is not None:
                        raw_sock.close()
                    if isinstance(exc, ssl.SSLError):
                        raise
                    if self._deadline is not None:
                        self._deadline.remaining()
                    last_err = exc
        if last_err is not None:
            raise last_err
        raise OSError(f"failed to connect to pinned IP(s) for {self.host}")


def _execute_single_hop(
    *,
    method: str,
    target: ValidatedEndpoint,
    headers: dict[str, str],
    body: bytes | None,
    timeout: float,
    max_bytes: int,
    pinned_ips: tuple[str, ...],
    connection_factory: Callable[[ValidatedEndpoint, tuple[str, ...], float], Any] | None = None,
) -> _RawHttpResponse:
    """Perform a single pinned HTTP hop. Factories are for trusted offline fixtures."""
    with _RequestDeadline(timeout) as deadline:
        conn = (
            connection_factory(target, pinned_ips, timeout)
            if connection_factory is not None
            else PinnedHTTPSConnection(target.host, target.port, pinned_ips=pinned_ips,
                                       timeout=timeout, deadline=deadline)
        )
        try:
            req_headers = dict(headers)
            req_headers.setdefault("Host", target.authority)
            conn.request(method, target.request_target, body=body, headers=req_headers)
            with conn.getresponse() as resp:
                deadline.remaining()
                raw = resp.read(max_bytes + 1)
                deadline.remaining()
                if len(raw) > max_bytes:
                    raise ValueError(f"response exceeds max_bytes={max_bytes}")
                resp_headers = {k.lower(): v for k, v in resp.getheaders()}
                return _RawHttpResponse(status=int(resp.status), url=target.url, headers=resp_headers, body=raw)
        except (OSError, http.client.HTTPException):
            deadline.remaining()
            raise
        finally:
            conn.close()


class _OriginRobotsPolicy:
    """Exact origin/port robots.txt policy evaluated before page or fallback retrieval."""

    def __init__(
        self,
        *,
        origin: tuple[str, str, int],
        user_agent: str,
        allow_all: bool,
        parser: RobotFileParser | None = None,
    ) -> None:
        self.origin = origin
        self.user_agent = user_agent
        self.allow_all = allow_all
        self._parser = parser

    def allows(self, url: str) -> bool:
        if self.allow_all:
            return True
        if self._parser is None:
            return False
        return self._parser.can_fetch(self.user_agent, url.split("#", 1)[0])

    def ensure_allowed(self, url: str) -> None:
        if not self.allows(url):
            raise PermissionError(f"robots.txt disallows {url}")


def _load_robots_policy(
    *,
    initial_target: ValidatedEndpoint,
    guard: PublicUrlGuard,
    user_agent: str,
    deadline_at: float,
    connection_factory: Callable[[ValidatedEndpoint, tuple[str, ...], float], Any] | None = None,
) -> tuple[_OriginRobotsPolicy, tuple[str, ...]]:
    """Fetch and parse origin's robots.txt with single-resolution pinning and fail-closed checks."""
    pinned_ips = initial_target.validated_ips
    current_url = initial_target.robots_url
    hops = 0

    while True:
        step_target = guard.bind_same_origin(initial_target, current_url)

        try:
            resp = _execute_single_hop(
                method="GET",
                target=step_target,
                headers={"User-Agent": user_agent},
                body=None,
                timeout=_seconds_left(deadline_at),
                max_bytes=MAX_ROBOTS_BYTES,
                pinned_ips=pinned_ips,
                connection_factory=connection_factory,
            )
        except (PublicUrlError, PermissionError):
            raise
        except (OSError, ValueError, http.client.HTTPException) as exc:
            raise RuntimeError(f"robots.txt fetch failed; failing closed: {exc}") from exc

        if resp.status in REDIRECT_STATUSES:
            location = resp.headers.get("location", "").strip()
            if not location:
                raise PublicUrlError("robots.txt redirect missing Location header")
            next_url = urljoin(current_url, location).split("#", 1)[0]
            guard.check_redirect(initial_target, next_url, hops, resolve_dns=False)
            hops += 1
            current_url = next_url
            continue
        if 300 <= resp.status < 400:
            raise PublicUrlError(f"robots.txt unsupported redirect HTTP {resp.status}")
        if resp.status == 200:
            rp = RobotFileParser()
            rp.parse(resp.body.decode("utf-8", "replace").splitlines())
            return _OriginRobotsPolicy(origin=initial_target.origin, user_agent=user_agent, allow_all=False, parser=rp), pinned_ips
        if resp.status in {404, 410}:
            return _OriginRobotsPolicy(origin=initial_target.origin, user_agent=user_agent, allow_all=True), pinned_ips
        if resp.status in AUTH_OR_RATE_STATUSES:
            raise PermissionError(f"robots.txt returned HTTP {resp.status}; failing closed")
        raise RuntimeError(f"robots.txt returned HTTP {resp.status}; failing closed")


class _TextOnlyParser(HTMLParser):
    """Extract text while skipping script, style, and noscript blocks."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self._hidden = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in {"script", "style", "noscript"}:
            self._hidden += 1

    def handle_endtag(self, tag: str) -> None:
        if tag in {"script", "style", "noscript"} and self._hidden:
            self._hidden -= 1

    def handle_data(self, data: str) -> None:
        if not self._hidden and data.strip():
            self.parts.append(data.strip())


class _ScopedMainParser(HTMLParser):
    """Lightweight stdlib <article>/<main> scoped extractor with chrome removal."""

    VOID_TAGS = frozenset(
        {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source", "track", "wbr"}
    )
    SKIP_TAGS = frozenset({"script", "style", "noscript", "svg", "nav", "footer", "template"})
    BLOCK_TAGS = frozenset({"h1", "h2", "h3", "h4", "p", "li", "pre", "tr", "section", "div", "article", "main"})

    def __init__(self, target_tag: str | None) -> None:
        super().__init__(convert_charrefs=True)
        self.target_tag = target_tag
        self._in_target = 0 if target_tag else 1
        self._skip = 0
        self._in_title = False
        self._in_h1 = False
        self._title_parts: list[str] = []
        self._h1_parts: list[str] = []
        self._lines: list[str] = []
        self._buf: list[str] = []

    def _flush(self) -> None:
        text = " ".join("".join(self._buf).split())
        if text:
            self._lines.append(text)
        self._buf = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "title":
            self._in_title = True
        if tag == "h1":
            self._in_h1 = True
        if tag in self.VOID_TAGS:
            return
        if self.target_tag and tag == self.target_tag:
            self._in_target += 1
        if tag in self.SKIP_TAGS:
            self._skip += 1
            return
        if self._in_target > 0 and self._skip == 0 and tag in self.BLOCK_TAGS:
            self._flush()
            if tag in {"h1", "h2", "h3"}:
                self._buf.append("#" * int(tag[1]) + " ")
            elif tag == "li":
                self._buf.append("- ")

    def handle_endtag(self, tag: str) -> None:
        if tag == "title":
            self._in_title = False
        if tag == "h1":
            self._in_h1 = False
        if tag in self.VOID_TAGS:
            return
        if tag in self.SKIP_TAGS and self._skip > 0:
            self._skip -= 1
            return
        if self._in_target > 0 and self._skip == 0 and tag in self.BLOCK_TAGS:
            self._flush()
        if self.target_tag and tag == self.target_tag and self._in_target > 0:
            self._in_target -= 1

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self._title_parts.append(data)
        if self._in_h1 and self._skip == 0:
            self._h1_parts.append(data)
        if self._in_target > 0 and self._skip == 0:
            self._buf.append(data)

    def render(self) -> str:
        self._flush()
        body = "\n".join(self._lines)
        if not body:
            return ""
        title = " ".join("".join(self._title_parts).split())
        h1 = " ".join("".join(self._h1_parts).split())
        heading = h1 or title
        if heading and heading.lower() not in body.lower():
            return f"# {heading}\n\n{body}"
        return body


def extract_html_text(html_str: str, *, mode: str = "scoped") -> str:
    """Extract clean text/markdown from HTML without third-party dependencies."""
    if mode == "textonly":
        parser = _TextOnlyParser()
        parser.feed(html_str)
        return "\n".join(parser.parts)
    if mode == "scoped":
        lowered = html_str.lower()
        target = "article" if "<article" in lowered else ("main" if "<main" in lowered else None)
        scoped = _ScopedMainParser(target)
        scoped.feed(html_str)
        rendered = scoped.render()
        if rendered:
            return rendered
        fallback = _TextOnlyParser()
        fallback.feed(html_str)
        return "\n".join(fallback.parts)
    raise ValueError(f"unsupported extraction mode: {mode}")


class DirectHtmlExtractor:
    """$0 pinned HTTPS extractor. Connection factories are trusted offline test code."""

    def __init__(
        self,
        *,
        mode: str = "scoped",
        user_agent: str = DEFAULT_USER_AGENT,
        timeout_seconds: float = 15.0,
        max_bytes: int = DEFAULT_MAX_BYTES,
        guard: PublicUrlGuard | None = None,
        connection_factory: Callable[[ValidatedEndpoint, tuple[str, ...], float], Any] | None = None,
    ) -> None:
        if mode not in {"scoped", "textonly"}:
            raise ValueError("mode must be 'scoped' or 'textonly'")
        self.mode = mode
        self.user_agent = user_agent
        self.timeout_seconds = timeout_seconds
        self.max_bytes = max_bytes
        self.guard = guard or PublicUrlGuard()
        self._connection_factory = connection_factory
        self._last_verified_robots: _OriginRobotsPolicy | None = None

    def extract(self, url: str) -> ExtractionResult:
        """Fetch a public HTTPS URL after origin/port + redirect robots.txt checks."""
        deadline_at = perf_counter() + self.timeout_seconds
        target_0 = self.guard.validate_target(url)
        robots_policy, pinned_ips = _load_robots_policy(
            initial_target=target_0,
            guard=self.guard,
            user_agent=self.user_agent,
            deadline_at=deadline_at,
            connection_factory=self._connection_factory,
        )
        self._last_verified_robots = robots_policy
        robots_policy.ensure_allowed(url)

        current_url = url
        hops = 0
        t0 = perf_counter()

        while True:
            step_target = self.guard.bind_same_origin(target_0, current_url)

            resp = _execute_single_hop(
                method="GET",
                target=step_target,
                headers={
                    "User-Agent": self.user_agent,
                    "Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.1",
                },
                body=None,
                timeout=_seconds_left(deadline_at),
                max_bytes=self.max_bytes,
                pinned_ips=pinned_ips,
                connection_factory=self._connection_factory,
            )

            if resp.status in REDIRECT_STATUSES:
                location = resp.headers.get("location", "").strip()
                if not location:
                    raise PublicUrlError("redirect response missing Location header")
                next_url = urljoin(current_url, location).split("#", 1)[0]
                self.guard.check_redirect(target_0, next_url, hops, resolve_dns=False)
                robots_policy.ensure_allowed(next_url)
                hops += 1
                current_url = next_url
                continue
            if 300 <= resp.status < 400:
                raise PublicUrlError(f"unsupported redirect HTTP {resp.status}")
            if resp.status in AUTH_OR_RATE_STATUSES:
                raise PermissionError(f"target returned HTTP {resp.status}; failing closed")
            if resp.status < 200 or resp.status >= 300:
                raise RuntimeError(f"target returned HTTP {resp.status}; failing closed")

            final_url = resp.url or current_url
            self.guard.bind_same_origin(target_0, final_url)
            if final_url != current_url:
                robots_policy.ensure_allowed(final_url)
            raw = resp.body
            status = resp.status
            break

        elapsed_ms = round((perf_counter() - t0) * 1000, 1)
        html_str = raw.decode("utf-8", "replace")
        content = extract_html_text(html_str, mode=self.mode)
        return ExtractionResult(
            requested_url=url,
            final_url=final_url,
            provider=f"direct_{self.mode}",
            http_status=status,
            content=content,
            char_count=len(content),
            est_tokens=round(len(content) / 4),
            elapsed_ms=elapsed_ms,
            raw_sha256=sha256(raw).hexdigest(),
            observed_at_utc=datetime.now(timezone.utc).isoformat(),
        )

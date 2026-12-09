"""Offline synthetic unit tests for aithos_pinned_https (zero live network calls)."""

from __future__ import annotations

import http.client
import io
import socket
import ssl
from threading import Event, Thread
from time import monotonic
import unittest
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import Request, urlopen


from aithos_pinned_https import extractor as implementation
from aithos_pinned_https import (  # noqa: E402
    DirectHtmlExtractor,
    PublicUrlError,
)


from aithos_pinned_https.extractor import PinnedHTTPSConnection, PublicUrlGuard


class _FakeResponse:
    def __init__(
        self,
        body: bytes,
        *,
        status: int = 200,
        url: str = "https://example.org/",
        headers: dict[str, str] | None = None,
    ) -> None:
        self._buf = io.BytesIO(body)
        self.status = status
        self._url = url
        self.headers = headers or {}

    def read(self, n: int = -1) -> bytes:
        return self._buf.read(n)

    def geturl(self) -> str:
        return self._url

    def getheaders(self) -> list[tuple[str, str]]:
        return list(self.headers.items())

    def __enter__(self) -> "_FakeResponse":
        return self

    def __exit__(self, *args: object) -> None:
        return None


def fixture_connection(callback):
    """Adapt the synthetic response callbacks to the single-hop fixture seam."""
    def factory(target, _ips, timeout):
        class Connection:
            def request(self, method, path, *, body, headers):
                assert path == target.request_target
                request = Request(target.url, data=body, headers=headers, method=method)
                try:
                    self.response = callback(request, timeout=timeout)
                except HTTPError as exc:
                    self.response = _FakeResponse(
                        exc.read(), status=exc.code, url=exc.geturl(), headers=dict(exc.headers),
                    )
                assert self.response.geturl() == target.url

            def getresponse(self):
                return self.response

            def close(self):
                pass
        return Connection()
    return factory


class _FakeRawSocket:
    def __init__(self, fail_connect: bool = False) -> None:
        self.fail_connect = fail_connect
        self.timeout: float | None = None
        self.connected_to: object = None
        self.closed = False

    def settimeout(self, timeout: float | None) -> None:
        self.timeout = timeout

    def connect(self, sockaddr: object) -> None:
        if self.fail_connect:
            raise OSError("simulated connect failure")
        self.connected_to = sockaddr

    def close(self) -> None:
        self.closed = True


class _FakeSSLContext:
    def __init__(
        self,
        *,
        check_hostname: bool = True,
        verify_mode: ssl.VerifyMode = ssl.CERT_REQUIRED,
        ssl_error: ssl.SSLError | None = None,
    ) -> None:
        self.check_hostname = check_hostname
        self.verify_mode = verify_mode
        self.ssl_error = ssl_error
        self.wrapped_calls: list[tuple[_FakeRawSocket, str | None]] = []

    def wrap_socket(self, sock: _FakeRawSocket, server_hostname: str | None = None) -> _FakeRawSocket:
        self.wrapped_calls.append((sock, server_hostname))
        if self.ssl_error is not None:
            raise self.ssl_error
        return sock


class PublicUrlGuardTests(unittest.TestCase):
    def setUp(self) -> None:
        self.guard = PublicUrlGuard(
            resolve_dns=True,
            resolver=lambda host, port: ["93.184.215.14"],
        )

    def test_blocks_non_https_and_private_and_credentials(self) -> None:
        bad_urls = [
            "http://example.org/",
            "https://127.0.0.1/",
            "https://10.0.0.1/",
            "https://100.64.0.1/",
            "https://169.254.169.254/latest/meta-data/",
            "https://[::1]/",
            "https://[::ffff:127.0.0.1]/",
            "https://[2002:7f00:1::]/",
            "https://[64:ff9b::7f00:1]/",
            "https://[2001:0:4136:e378:8000:63bf:3fff:fdd2]/",
            "https://localhost/admin",
            "https://fixture.local/blocked",
            "https://svc.corp/secret",
            "https://user:pass@example.org/",
            "https://example.org/path\\evil",
            "https://example.org/\n",
        ]
        for url in bad_urls:
            with self.subTest(url=url):
                with self.assertRaises(PublicUrlError):
                    self.guard.validate(url)

    def test_blocks_dns_rebinding_to_private_ip(self) -> None:
        rebinding_guard = PublicUrlGuard(
            resolve_dns=True,
            resolver=lambda host, port: ["192.168.1.10"],
        )
        with self.assertRaises(PublicUrlError):
            rebinding_guard.validate("https://rebind.example.org/")

    def test_blocks_cross_host_redirect(self) -> None:
        with self.assertRaises(PublicUrlError):
            self.guard.check_redirect("example.org", "https://other.example.org/page", 0)
        with self.assertRaises(PublicUrlError):
            self.guard.check_redirect(("https", "example.org", 443), "https://example.org:8443/page", 0)

    def test_allows_public_https_ip_and_hostname(self) -> None:
        self.assertEqual(self.guard.validate("https://example.org/docs"), "https://example.org/docs")
        self.assertEqual(self.guard.validate("https://93.184.215.14/"), "https://93.184.215.14/")
        ep = self.guard.validate_target("https://example.org:8443/docs?a=1")
        self.assertEqual(ep.origin, ("https", "example.org", 8443))
        self.assertEqual(ep.robots_url, "https://example.org:8443/robots.txt")
        self.assertEqual(ep.validated_ips, ("93.184.215.14",))


class PinnedTLSAndDNSDriftTests(unittest.TestCase):
    def test_pinned_https_connection_binds_numeric_ip_and_verifies_tls_hostname(self) -> None:
        sockets: list[_FakeRawSocket] = []
        ctx = _FakeSSLContext(check_hostname=True, verify_mode=ssl.CERT_REQUIRED)

        def sock_factory(family: int, socktype: int, proto: int) -> _FakeRawSocket:
            s = _FakeRawSocket()
            sockets.append(s)
            return s

        conn = PinnedHTTPSConnection(
            "example.org",
            8443,
            pinned_ips=("93.184.215.14",),
            timeout=5.0,
            ssl_context=ctx,  # type: ignore[arg-type]
            socket_factory=sock_factory,  # type: ignore[arg-type]
        )
        conn.connect()
        self.assertEqual(len(sockets), 1)
        self.assertEqual(sockets[0].connected_to, ("93.184.215.14", 8443))
        self.assertEqual(ctx.wrapped_calls, [(sockets[0], "example.org")])

    def test_pinned_https_connection_rejects_insecure_ssl_context_and_cert_errors(self) -> None:
        bad_ctx = _FakeSSLContext(check_hostname=False, verify_mode=ssl.CERT_NONE)
        with self.assertRaises(PublicUrlError):
            PinnedHTTPSConnection(
                "example.org",
                443,
                pinned_ips=("93.184.215.14",),
                ssl_context=bad_ctx,  # type: ignore[arg-type]
            )

        sockets: list[_FakeRawSocket] = []
        failing_ctx = _FakeSSLContext(
            check_hostname=True,
            verify_mode=ssl.CERT_REQUIRED,
            ssl_error=ssl.SSLCertVerificationError("hostname mismatch"),
        )

        def sock_factory(family: int, socktype: int, proto: int) -> _FakeRawSocket:
            s = _FakeRawSocket()
            sockets.append(s)
            return s

        conn = PinnedHTTPSConnection(
            "example.org",
            443,
            pinned_ips=("93.184.215.14", "93.184.215.15"),
            ssl_context=failing_ctx,  # type: ignore[arg-type]
            socket_factory=sock_factory,  # type: ignore[arg-type]
        )
        with self.assertRaises(ssl.SSLCertVerificationError):
            conn.connect()
        # Must fail closed immediately on TLS verification failure without trying second IP.
        self.assertEqual(len(sockets), 1)
        self.assertTrue(sockets[0].closed)

    def test_pinned_transport_resolves_once_even_when_dns_flips_mid_session(self) -> None:
        for flipped_ip in ("127.0.0.1", "1.1.1.1"):
            with self.subTest(flipped_ip=flipped_ip):
                dns_calls = 0

                def resolver(host: str, port: int) -> list[str]:
                    nonlocal dns_calls
                    dns_calls += 1
                    return ["93.184.215.14"] if dns_calls == 1 else [flipped_ip]

                pinned_seen: list[tuple[str, tuple[str, ...]]] = []

                class _FakeConn:
                    def __init__(self, target, pinned_ips: tuple[str, ...]) -> None:
                        self.target = target
                        self.pinned_ips = pinned_ips
                        self._req_target = target.request_target

                    def request(self, method: str, req_target: str, body=None, headers=None) -> None:
                        self._req_target = req_target
                        pinned_seen.append((req_target, self.pinned_ips))

                    def getresponse(self):
                        if self._req_target == "/robots.txt":
                            return _FakeResponse(b"User-agent: *\nAllow: /\n")
                        if self._req_target == "/old":
                            return _FakeResponse(b"", status=302, headers={"Location": "/docs"})
                        return _FakeResponse(b"<html><body><main><p>Pinned OK</p></main></body></html>")

                    def close(self) -> None:
                        return None

                ext = DirectHtmlExtractor(
                    guard=PublicUrlGuard(resolve_dns=True, resolver=resolver),
                    connection_factory=lambda target, ips, timeout: _FakeConn(target, ips),
                )
                res = ext.extract("https://example.org/old")
                self.assertEqual(dns_calls, 1)
                self.assertEqual(res.final_url, "https://example.org/docs")
                self.assertEqual(
                    pinned_seen,
                    [
                        ("/robots.txt", ("93.184.215.14",)),
                        ("/old", ("93.184.215.14",)),
                        ("/docs", ("93.184.215.14",)),
                    ],
                )
                if flipped_ip == "127.0.0.1":
                    with self.assertRaises(PublicUrlError):
                        ext.extract("https://example.org/fresh")

    def test_redirect_following_opener_is_not_a_transport_option(self) -> None:
        with self.assertRaises(TypeError):
            DirectHtmlExtractor(opener=urlopen)


class DirectHtmlExtractorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.guard = PublicUrlGuard(resolve_dns=True, resolver=lambda h, p: ["93.184.215.14"])

    def test_robots_disallow_and_fail_closed_503_and_allow_404(self) -> None:
        def opener_disallow(req, timeout=15):
            if req.full_url.endswith("/robots.txt"):
                return _FakeResponse(b"User-agent: *\nDisallow: /private\n", status=200, url=req.full_url)
            raise AssertionError("page fetch should not run when disallowed")

        ext = DirectHtmlExtractor(guard=self.guard, connection_factory=fixture_connection(opener_disallow))
        with self.assertRaises(PermissionError):
            ext.extract("https://example.org/private/data")

        def opener_503(req, timeout=15):
            raise HTTPError(req.full_url, 503, "Service Unavailable", {}, io.BytesIO(b""))

        ext_503 = DirectHtmlExtractor(guard=self.guard, connection_factory=fixture_connection(opener_503))
        with self.assertRaises(RuntimeError):
            ext_503.extract("https://example.org/page")

        def opener_404_robots(req, timeout=15):
            if req.full_url.endswith("/robots.txt"):
                raise HTTPError(req.full_url, 404, "Not Found", {}, io.BytesIO(b""))
            return _FakeResponse(b"<html><title>OK</title><body><main><p>Public text</p></main></body></html>", url=req.full_url)

        ext_404 = DirectHtmlExtractor(guard=self.guard, connection_factory=fixture_connection(opener_404_robots))
        res = ext_404.extract("https://example.org/page")
        self.assertEqual(res.http_status, 200)
        self.assertIn("Public text", res.content)

    def test_scoped_strips_nav_and_footer_reduces_tokens_and_records_sha(self) -> None:
        html = (
            b"<html><head><title>Repo Guide</title><script>var x=1;</script></head>"
            b"<body><nav>Home Sign in Products Enterprise Pricing Copilot</nav>"
            b"<article><h1>Repo Guide</h1><p>Apache-2.0 license and SKILL.md layout.</p></article>"
            b"<footer>Copyright 2026 Terms Privacy Security</footer></body></html>"
        )

        def opener(req, timeout=15):
            if req.full_url.endswith("/robots.txt"):
                return _FakeResponse(b"User-agent: *\nAllow: /\n", url=req.full_url)
            return _FakeResponse(html, url=req.full_url)

        scoped = DirectHtmlExtractor(mode="scoped", guard=self.guard, connection_factory=fixture_connection(opener)).extract("https://example.org/repo")
        textonly = DirectHtmlExtractor(mode="textonly", guard=self.guard, connection_factory=fixture_connection(opener)).extract("https://example.org/repo")

        self.assertEqual(scoped.provider, "direct_scoped")
        self.assertIn("Repo Guide", scoped.content)
        self.assertIn("Apache-2.0", scoped.content)
        self.assertNotIn("Sign in", scoped.content)
        self.assertNotIn("Terms Privacy", scoped.content)
        self.assertLess(scoped.est_tokens, textonly.est_tokens)
        self.assertEqual(scoped.raw_sha256, textonly.raw_sha256)
        self.assertEqual(len(scoped.raw_sha256), 64)

    def test_exact_origin_port_robots_and_fail_closed_auth_rate_limit(self) -> None:
        seen_urls: list[str] = []

        def opener_port_disallow(req, timeout=15):
            seen_urls.append(req.full_url)
            if req.full_url == "https://example.org:8443/robots.txt":
                return _FakeResponse(b"User-agent: *\nDisallow: /restricted\n", url=req.full_url)
            if req.full_url == "https://example.org:8443/docs":
                return _FakeResponse(b"<html><body><main><p>Port 8443 docs</p></main></body></html>", url=req.full_url)
            raise AssertionError(f"unexpected URL: {req.full_url}")

        ext = DirectHtmlExtractor(guard=self.guard, connection_factory=fixture_connection(opener_port_disallow))
        res = ext.extract("https://example.org:8443/docs")
        self.assertIn("Port 8443 docs", res.content)
        self.assertEqual(seen_urls[0], "https://example.org:8443/robots.txt")

        with self.assertRaises(PermissionError):
            ext.extract("https://example.org:8443/restricted/item")

        for status in (401, 403, 429):
            with self.subTest(robots_status=status):
                def opener_robots_status(req, timeout=15, code=status):
                    return _FakeResponse(b"denied", status=code, url=req.full_url)

                with self.assertRaises(PermissionError):
                    DirectHtmlExtractor(guard=self.guard, connection_factory=fixture_connection(opener_robots_status)).extract("https://example.org/p")

        fc_calls = 0

        for status in (401, 402, 403, 407, 429):
            with self.subTest(status=status):
                def denied(req, timeout, code=status):
                    reply = 404 if req.full_url.endswith("/robots.txt") else code
                    return _FakeResponse(b"", status=reply, url=req.full_url)
                configured = DirectHtmlExtractor(guard=self.guard, connection_factory=fixture_connection(denied))
                with self.assertRaises(PermissionError):
                    configured.extract("https://example.org/gated")

    def test_redirects_denied_and_redirect_path_robots_enforced(self) -> None:
        bad_locations = [
            "https://other.example.org/steal",
            "https://example.org:8443/port-hop",
            "http://example.org/downgrade",
            "https://127.0.0.1/ssrf",
            "",
        ]
        for loc in bad_locations:
            with self.subTest(location=loc):
                def opener_bad_redir(req, timeout=15, target_loc=loc):
                    if req.full_url.endswith("/robots.txt"):
                        return _FakeResponse(b"User-agent: *\nAllow: /\n", url=req.full_url)
                    headers = {"Location": target_loc} if target_loc else {}
                    return _FakeResponse(b"", status=302, url=req.full_url, headers=headers)

                with self.assertRaises(PublicUrlError):
                    DirectHtmlExtractor(guard=self.guard, connection_factory=fixture_connection(opener_bad_redir)).extract("https://example.org/start")

        # Exceeding max_redirects fails closed
        def opener_loop(req, timeout=15):
            if req.full_url.endswith("/robots.txt"):
                return _FakeResponse(b"User-agent: *\nAllow: /\n", url=req.full_url)
            return _FakeResponse(b"", status=302, url=req.full_url, headers={"Location": "/next"})

        with self.assertRaises(PublicUrlError):
            DirectHtmlExtractor(
                guard=PublicUrlGuard(resolve_dns=True, resolver=lambda h, p: ["93.184.215.14"], max_redirects=2),
                connection_factory=fixture_connection(opener_loop),
            ).extract("https://example.org/start")

        # Redirect to a robots-disallowed path on the same origin must fail BEFORE fetching the redirect target
        fetched_paths: list[str] = []

        def opener_redir_to_disallowed(req, timeout=15):
            fetched_paths.append(req.full_url)
            if req.full_url.endswith("/robots.txt"):
                return _FakeResponse(b"User-agent: *\nDisallow: /private\n", url=req.full_url)
            if req.full_url == "https://example.org/public":
                return _FakeResponse(b"", status=302, url=req.full_url, headers={"Location": "/private/secret"})
            raise AssertionError("disallowed redirect target must never be fetched")

        with self.assertRaises(PermissionError):
            DirectHtmlExtractor(guard=self.guard, connection_factory=fixture_connection(opener_redir_to_disallowed)).extract("https://example.org/public")
        self.assertEqual(fetched_paths, ["https://example.org/robots.txt", "https://example.org/public"])

        # Allowed same-origin redirect succeeds
        def opener_redir_allowed(req, timeout=15):
            if req.full_url.endswith("/robots.txt"):
                return _FakeResponse(b"User-agent: *\nDisallow: /private\n", url=req.full_url)
            if req.full_url == "https://example.org/old":
                return _FakeResponse(b"", status=301, url=req.full_url, headers={"Location": "/docs/new"})
            if req.full_url == "https://example.org/docs/new":
                return _FakeResponse(b"<html><body><main><p>New destination</p></main></body></html>", url=req.full_url)
            raise AssertionError(f"unexpected {req.full_url}")

        ok_res = DirectHtmlExtractor(guard=self.guard, connection_factory=fixture_connection(opener_redir_allowed)).extract("https://example.org/old")
        self.assertEqual(ok_res.final_url, "https://example.org/docs/new")
        self.assertIn("New destination", ok_res.content)


class ReviewRegressionTests(unittest.TestCase):
    def setUp(self):
        self.guard = PublicUrlGuard(resolver=lambda host, port: ["93.184.215.14"])


    def test_review_f3_deadline_interrupts_trickled_headers_and_body(self):
        for prefix in (
            b"HTTP/1.1 200 OK\r\nX-Trickle: ",
            b"HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n",
        ):
            with self.subTest(prefix=prefix):
                reader, writer = socket.socketpair()
                stop = Event()

                def trickle():
                    try:
                        writer.sendall(prefix)
                        while not stop.wait(0.015):
                            writer.sendall(b"x")
                    except OSError:
                        pass

                class WireConnection:
                    def __init__(self, *args, deadline, **kwargs):
                        deadline.track(reader)

                    def request(self, *args, **kwargs):
                        pass

                    def getresponse(self):
                        response = http.client.HTTPResponse(reader)
                        response.begin()
                        return response

                    def close(self):
                        reader.close()

                with reader, writer:
                    feeder = Thread(target=trickle, daemon=True)
                    feeder.start()
                    target = self.guard.validate_target("https://example.org/page")
                    try:
                        start = monotonic()
                        with patch.object(implementation, "PinnedHTTPSConnection", WireConnection):
                            with self.assertRaisesRegex(TimeoutError, "whole HTTP request deadline"):
                                implementation._execute_single_hop(
                                    method="GET", target=target, headers={}, body=None, timeout=0.18,
                                    max_bytes=100000, pinned_ips=target.validated_ips,
                                )
                        self.assertLess(monotonic() - start, 1.5)
                    finally:
                        stop.set()
                        feeder.join(timeout=1)

    def test_review_f3_robots_and_redirects_share_the_direct_deadline(self):
        elapsed = 0.0
        seen = []

        def request(**kw):
            nonlocal elapsed
            url = kw["target"].url
            seen.append((kw["target"].request_target, kw["timeout"]))
            if url.endswith("/robots.txt"):
                elapsed = 7.0
                return implementation._RawHttpResponse(404, url, {}, b"")
            elapsed = 10.0
            return implementation._RawHttpResponse(302, url, {"location": "/next"}, b"")

        client = DirectHtmlExtractor(guard=self.guard, timeout_seconds=10)
        with patch.object(implementation, "perf_counter", side_effect=lambda: elapsed), \
             patch.object(implementation, "_execute_single_hop", side_effect=request):
            with self.assertRaisesRegex(TimeoutError, "whole HTTP request deadline"):
                client.extract("https://example.org/old")
        self.assertEqual(seen, [("/robots.txt", 10.0), ("/old", 3.0)])

    def test_review_f4_path_parameters_are_identical_for_robots_and_wire(self):
        seen = []

        class Connection:
            def __init__(self, target, ips, timeout):
                self.target = target

            def request(self, method, path, **kwargs):
                seen.append(path)

            def getresponse(self):
                if self.target.request_target == "/robots.txt":
                    return _FakeResponse(b"User-agent: *\nDisallow: /a/b;v=blocked\n")
                return _FakeResponse(b"<main>offline</main>")

            def close(self):
                pass

        client = DirectHtmlExtractor(guard=self.guard, connection_factory=Connection)
        client.extract("https://example.org/a/b;v=1?q=2")
        self.assertEqual(seen, ["/robots.txt", "/a/b;v=1?q=2"])
        with self.assertRaises(PermissionError):
            client.extract("https://example.org/a/b;v=blocked?q=2")
        self.assertEqual(seen, ["/robots.txt", "/a/b;v=1?q=2", "/robots.txt"])

    def test_review_f5_new_special_use_ipv6_is_rejected_for_literals_and_dns(self):
        for ip in ("3fff::1", "3fff:fff::1", "5f00::1", "2002:0808:0808::1"):
            with self.subTest(ip=ip):
                with self.assertRaises(PublicUrlError):
                    self.guard.validate_target(f"https://[{ip}]/")
                guard = PublicUrlGuard(resolver=lambda host, port: ["93.184.215.14", ip])
                with self.assertRaises(PublicUrlError):
                    guard.validate_target("https://example.org/")
        self.assertEqual(self.guard.validate_target("https://[2606:4700::1111]/").validated_ips,
                         ("2606:4700::1111",))


if __name__ == "__main__":
    unittest.main()

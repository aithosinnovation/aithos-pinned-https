# Aithos Pinned HTTPS

A small Python library and CLI that extract readable text from a public HTTPS page. This is useful when you need source provenance and predictable network behavior for documentation or research workflows. The direct transport pins validated public addresses, verifies TLS for the original hostname, and checks robots rules before each page hop.

## Install

Requires Python 3.11 or newer. The release was tested on Linux with Python 3.12. The runtime uses only the standard library.

```sh
git clone https://github.com/aithosinnovation/aithos-pinned-https.git
cd aithos-pinned-https
python3 -m venv .venv
. .venv/bin/activate
python -m pip install .
```

You can also run the module directly from the checkout.

## Run

Try the fictional HTML fixture offline. The command prints the report content with navigation and footer omitted.

```sh
python3 -m aithos_pinned_https --fixture examples/sample.html
```

Fetch one public page. Respect the site's terms and access controls.

```sh
python3 -m aithos_pinned_https https://example.org/
```

Use the library to keep the source URL and the SHA-256 of the response bytes alongside the text.

```python
from aithos_pinned_https import DirectHtmlExtractor

result = DirectHtmlExtractor(mode="scoped").extract("https://example.org/")
print(result.final_url, result.raw_sha256)
print(result.content)
```

## Tests

```sh
python3 -B -m unittest discover -s tests -v
```

Tests use synthetic HTTP responses or a local socket pair. CI runs the suite without a paid service or provider credential.

## Limits

- The extractor reads static HTML. JavaScript rendering, authentication, aggregation, and Firecrawl service calls are outside this release.
- Redirects must stay on the exact HTTPS origin. DNS and address checks are conservative and can reject some otherwise reachable hosts. System DNS resolution cannot be interrupted by the HTTP deadline. All 6to4 and Teredo addresses are blocked. IPv6-only TLS was outside the release tests. macOS is expected to work, and Windows remains untested.
- Robots interpretation uses Python's standard library. Robots compliance does not establish legal permission to fetch or reuse content.
- Returned text is untrusted. Use explicit URL allowlists and network isolation when adding this library to an application that accepts arbitrary input. The connection factory is an offline test seam for trusted code.

## License and attribution

MIT. Aithos Innovation authored the direct HTTPS implementation independently. This release includes no Firecrawl code or service integration. See [Security policy](SECURITY.md).

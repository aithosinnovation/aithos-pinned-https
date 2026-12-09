"""Command-line entry point for public HTTPS and offline HTML fixtures."""

import argparse
import http.client
from pathlib import Path

from .extractor import DEFAULT_MAX_BYTES, DirectHtmlExtractor, extract_html_text


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("url", nargs="?", help="One public HTTPS page")
    source.add_argument("--fixture", type=Path, help="Read a local HTML example offline")
    args = parser.parse_args()
    try:
        if args.fixture is None:
            content = DirectHtmlExtractor().extract(args.url).content
        else:
            with args.fixture.open("rb") as stream:
                raw = stream.read(DEFAULT_MAX_BYTES + 1)
            if len(raw) > DEFAULT_MAX_BYTES:
                raise ValueError("fixture exceeds the byte cap")
            content = extract_html_text(raw.decode("utf-8", "replace"), mode="scoped")
    except (OSError, ValueError, RuntimeError, http.client.HTTPException) as error:
        parser.exit(2, f"Extraction held ({type(error).__name__}).\n")
    print(content)


if __name__ == "__main__":
    main()

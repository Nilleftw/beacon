"""Validate the observed Fortinet PSIRT catalog and its pagination."""

from dataclasses import dataclass
from html.parser import HTMLParser
from urllib.parse import parse_qs, urlencode, urlsplit

from fortiwatch.csaf import ADVISORY_ID
from fortiwatch.fortinet import MAX_BYTES

CATALOG_URL = "https://fortiguard.fortinet.com/psirt"
MAX_PAGES = 200
OTHER_FILTERS = ("date", "severity", "component", "discovered", "attack_type", "version")


def catalog_url(page: int, products: tuple[str, ...]) -> str:
    if page == 1:
        return CATALOG_URL
    return CATALOG_URL + "?" + urlencode({"page": page, "product": ",".join(products)})


def catalog_page_number(url: str) -> int:
    if url == CATALOG_URL:
        return 1
    if len(url) > 4096:
        raise ValueError("catalog URL exceeds limit")
    parts = urlsplit(url)
    if (parts.scheme, parts.netloc, parts.path, parts.fragment) != (
        "https", "fortiguard.fortinet.com", "/psirt", "",
    ):
        raise ValueError("unexpected PSIRT catalog URL")
    query = parse_qs(parts.query, strict_parsing=True)
    page, product = query.get("page", []), query.get("product", [])
    if (set(query) != {"page", "product"} or len(page) != 1 or len(product) != 1
        or not page[0].isascii() or not page[0].isdigit()
        or not 2 <= int(page[0]) <= MAX_PAGES or len(product[0]) > 2000):
        raise ValueError("invalid PSIRT catalog page or filter")
    return int(page[0])


class _Catalog(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.ids: list[str] = []
        self.totals: list[int] = []
        self.products: set[str] = set()
        self.next_links: set[str] = set()
        self._inside_rows = False
        self._inside_products = False
        self._paragraph = False
        self._total = False
        self._bold: list[str] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        fields = dict(attrs)
        if tag == "section":
            self._inside_rows = fields.get("class") == "table-body"
        if tag == "select":
            self._inside_products = fields.get("id") == "product_filter"
        if tag == "option" and self._inside_products and "selected" in fields:
            self.products.update((fields.get("value") or "").split(","))
        if tag == "p":
            self._paragraph, self._total = True, False
        if tag == "b":
            self._bold = []
        if tag == "a" and fields.get("aria-label") == "Next":
            self.next_links.add(fields.get("href") or "")

    def handle_endtag(self, tag: str) -> None:
        if tag == "b" and self._bold is not None:
            word = "".join(self._bold).strip().split(maxsplit=1)
            if self._total and word and word[0].isascii() and word[0].isdigit():
                self.totals.append(int(word[0]))
            if self._inside_rows and word and ADVISORY_ID.fullmatch(word[0]):
                self.ids.append(word[0])
            self._bold = None
        if tag == "section":
            self._inside_rows = False
        if tag == "select":
            self._inside_products = False
        if tag == "p":
            self._paragraph, self._total = False, False

    def handle_data(self, data: str) -> None:
        if self._bold is not None:
            self._bold.append(data)
        elif self._paragraph and data.strip() == "Total:":
            self._total = True


@dataclass(frozen=True)
class CatalogPage:
    ids: tuple[str, ...]
    products: tuple[str, ...]
    total: int
    has_next: bool


def parse_catalog_page(raw: bytes, page: int) -> CatalogPage:
    if len(raw) > MAX_BYTES:
        raise ValueError("catalog page exceeds byte limit")
    parser = _Catalog()
    parser.feed(raw.decode("utf-8"))
    parser.close()
    products = tuple(sorted(parser.products))
    if (len(parser.totals) != 1 or not products or not products[0] or len(parser.next_links) > 1
        or not 1 <= len(parser.ids) <= 50 or len(set(parser.ids)) != len(parser.ids)):
        raise ValueError("unexpected PSIRT catalog structure")
    total = parser.totals[0]
    if not len(parser.ids) <= total <= MAX_PAGES * 50:
        raise ValueError("unexpected PSIRT catalog total")
    has_next = bool(parser.next_links)
    if has_next:
        parts = urlsplit(next(iter(parser.next_links)))
        params = parse_qs(parts.query, keep_blank_values=True, strict_parsing=True)
        link_products = params.pop("product", [])
        if ((parts.scheme, parts.netloc, parts.path, parts.fragment) != ("", "", "/psirt", "")
            or params.pop("page", []) != [str(page + 1)] or page >= MAX_PAGES
            or len(link_products) != 1 or sorted(link_products[0].split(",")) != list(products)
            or any(name not in OTHER_FILTERS or values != [""] for name, values in params.items())):
            raise ValueError("PSIRT catalog next link changed scope or page sequence")
    return CatalogPage(tuple(parser.ids), products, total, has_next)

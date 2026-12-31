"""One catalogue worker for opted-in public vendor sources; never contacts devices."""

from __future__ import annotations

import json
import threading
import time
from collections import defaultdict
from collections.abc import Callable
from typing import Any
from urllib.parse import urljoin, urlsplit

import httpx
from sqlalchemy import Engine, text

from beacon import (
    hpe_aruba,
    hpe_catalog,
    juniper_catalog,
    mikrotik_catalog,
    netgate_catalog,
    network_lifecycle,
    ubiquiti,
)
from beacon.importer import engine_from_env
from beacon.vendor_catalog import MAX_BYTES, PAN_URLS, build_panos
from beacon.vendor_modules import archive_configured
from beacon.vendor_products import PRODUCTS, ProductPolicy, catalog_kind, policy
from tools.cve_archive_worker import start as start_archive_worker
from tools.cvelist_lab import SourcePaused
from tools.direct_vendor_source import Summary, synchronize_netgate
from tools.direct_vendor_source import synchronize as synchronize_direct

INTERVAL = 24 * 3600
RETRY = 15 * 60
VENDORS = ("palo_alto", "ubiquiti", "juniper", "mikrotik", "netgate", "hpe")


def fetch(client: httpx.Client, url: str) -> bytes:
    allowed = {urlsplit(value).netloc for value in PAN_URLS}
    allowed.update({"www.ui.com", "ui.com", urlsplit(juniper_catalog.URL).netloc})
    exact = {*hpe_catalog.URLS, *mikrotik_catalog.URLS, netgate_catalog.URL, *netgate_catalog.HARDWARE_URLS,
             network_lifecycle.PAN_SOFTWARE_URL, *network_lifecycle.JUNOS_URLS.values(),
             *network_lifecycle.JUNIPER_HARDWARE_URLS, network_lifecycle.UI_LIFECYCLE_API}
    current = url
    for _ in range(4):
        parsed = urlsplit(current)
        if (parsed.scheme != "https" or parsed.username or parsed.password
                or (current not in exact if url in exact else parsed.netloc not in allowed)):
            raise ValueError("Unapproved catalog URL")
        if parsed.netloc in {"www.ui.com", "ui.com"} and not (
            parsed.path.startswith("/download/") or parsed.path.startswith("/us/en/download/")
        ):
            raise ValueError("Unexpected UniFi catalog path")
        headers = {"Accept-Encoding": "identity"}
        if url == network_lifecycle.UI_LIFECYCLE_API:
            headers["Accept"] = "application/json"
        elif current in hpe_catalog.URLS:
            headers.update({"User-Agent": hpe_catalog.USER_AGENT, "Accept": "*/*"})
        with client.stream("GET", current, headers=headers) as response:
            if response.is_redirect:
                if url in exact:
                    raise ValueError("Unexpected catalog redirect")
                current = urljoin(current, response.headers.get("location", ""))
                continue
            response.raise_for_status()
            if url == network_lifecycle.UI_LIFECYCLE_API and (
                    response.headers.get("content-type", "").split(";")[0].strip() != "application/json"):
                raise ValueError("Unexpected lifecycle response type")
            chunks = bytearray()
            for chunk in response.iter_bytes():
                chunks.extend(chunk)
                if len(chunks) > MAX_BYTES:
                    raise ValueError("Public catalog source too large")
            return bytes(chunks)
    raise ValueError("Catalog redirect limit exceeded")


def retrieve(vendor: str = "palo_alto", *, keep_going: Callable[[], bool] | None = None,
             selection: ProductPolicy = ProductPolicy(None)) -> dict[str, Any]:
    with httpx.Client(timeout=httpx.Timeout(30, connect=10), follow_redirects=False) as client:

        def selected_fetch(url: str) -> bytes:
            if keep_going is not None and not keep_going():
                raise SourcePaused
            return fetch(client, url)

        if vendor == "hpe":
            if not selection.catalog_includes(vendor, "AOS-CX"):
                raise SourcePaused
            return hpe_catalog.build_catalog(*(selected_fetch(url) for url in hpe_catalog.URLS))
        if vendor == "mikrotik":
            return mikrotik_catalog.build_catalog(*(selected_fetch(url) for url in mikrotik_catalog.URLS))
        if vendor == "netgate":
            hardware = (
                [selected_fetch(url) for url in netgate_catalog.HARDWARE_URLS]
                if selection.catalog_includes(vendor, "pfSense Plus") else []
            )
            return netgate_catalog.build_catalog(selected_fetch(netgate_catalog.URL), *hardware)
        if vendor == "palo_alto":
            return build_panos(*(selected_fetch(url) for url in PAN_URLS),
                               software_lifecycle=selected_fetch(network_lifecycle.PAN_SOFTWARE_URL))
        if vendor == "juniper":
            return juniper_catalog.build_catalog(
                selected_fetch(juniper_catalog.URL),
                software_lifecycle={
                    product: selected_fetch(url) for product, url in network_lifecycle.JUNOS_URLS.items()
                    if selection.catalog_includes(vendor, product)
                },
                hardware_lifecycle={url: selected_fetch(url)
                                    for url in network_lifecycle.JUNIPER_HARDWARE_URLS},
            )
        if vendor == "ubiquiti":

            def product(url: str) -> bytes | None:
                try:
                    return selected_fetch(url)
                except httpx.HTTPStatusError as exc:
                    # An explicitly listed product may have no public product
                    # page; record the model but no firmware compatibility.
                    if exc.response.status_code == 404:
                        return None
                    raise

            # Network Application releases share hardware download pages. The
            # product data is filtered after verification in that case.
            # Application releases may appear on the existing UniFi network
            # hardware pages, not Protect cameras or UISP EdgeRouter pages.
            include = None if selection.products is None else (
                lambda name: selection.catalog_includes(vendor, name) or (
                    selection.catalog_includes(vendor, "unifi network application")
                    and name in {"UniFi OS", "UniFi Access Points", "UniFi Switches", "UniFi Gateways",
                                 "UniFi OS Server"}))
            catalog = ubiquiti.build_catalog(selected_fetch(ubiquiti.INDEX), product,
                                            include_family=include, lifecycle=None)
            if any(selection.catalog_includes(vendor, family) for family in (
                    "UniFi OS", "UniFi Access Points", "UniFi Switches", "UniFi Gateways",
                    "UniFi Protect Cameras")):
                try:
                    network_lifecycle.merge_unifi_lifecycle_article(
                        catalog, selected_fetch(network_lifecycle.UI_LIFECYCLE_API), include)
                except (httpx.HTTPError, ValueError):
                    # An optional lifecycle lookup never invalidates verified releases.
                    # SourcePaused escapes, preventing publication after a pause.
                    catalog["lifecycle_refresh_state"] = "failed"
                    catalog["limitations"].append(
                        "Lifecycle lookup failed; prior verified statuses retained if available.")
            return catalog
    raise ValueError("Unsupported catalog vendor")


def retain_excluded_catalog(vendor: str, latest: dict[str, Any], prior: dict[str, Any] | None,
                            selection: ProductPolicy) -> dict[str, Any]:
    """Refresh selected product families, retain verified excluded families unchanged."""
    if selection.products is None:
        return latest
    if vendor == "palo_alto":
        return latest  # PAN-OS is the sole verified catalog family.
    old = prior or {}
    result = dict(latest)
    for field in ("models", "releases", "software_lifecycle"):
        if field not in latest and field not in old:
            continue
        result[field] = (
            [row for row in latest.get(field, []) if selection.catalog_includes(vendor, row["product"])] +
            [row for row in old.get(field, []) if not selection.catalog_includes(vendor, row["product"])]
        )
    result["unresolved_model_groups"] = sorted(set(latest.get("unresolved_model_groups", [])) |
                                           set(old.get("unresolved_model_groups", [])))
    sources = {tuple(sorted(row.items())): row
               for row in [*latest.get("sources", []), *old.get("sources", [])]}
    result["sources"] = list(sources.values())
    result["limitations"] = [*latest.get("limitations", []),
        "Excluded product catalog records are retained from their last verification."]
    return result


def synchronize(
    engine: Engine, retrieve_catalog: Callable[[], dict[str, Any]] | None = None, *, vendor: str = "palo_alto"
) -> bool:
    if vendor not in VENDORS:
        raise ValueError("Unsupported catalog vendor")
    params = {"vendor": vendor}
    # Each refresh is atomic, and deliberately leaves previous verified data and
    # manually recorded model identities intact on failure.
    with engine.begin() as conn:
        if not conn.scalar(text("SELECT enabled FROM cve_selection WHERE vendor=:vendor"), params):
            return False
        selection = policy(conn, vendor)
        if not any(catalog_kind(vendor, product) != "none" and selection.catalog_includes(vendor, product)
                   for product in PRODUCTS[vendor]):
            return False  # Advisory-only selection must not trigger catalog requests.
        due = conn.scalar(
            text("""
            SELECT NOT EXISTS (SELECT FROM vendor_catalog_snapshots WHERE vendor=:vendor
              AND state <> 'paused' AND product_generation=:generation
              AND attempted_at > now() - make_interval(
                  secs=>CASE WHEN state='failed' THEN :retry ELSE :interval END))
            """),
            {"retry": RETRY, "interval": INTERVAL * (7 if vendor == "ubiquiti" else 1),
             "generation": selection.generation, **params},
        )
        if not due:
            return False
        conn.execute(
            text("""
            INSERT INTO vendor_catalog_snapshots(vendor,state,product_generation)
            VALUES (:vendor,'syncing',:generation) ON CONFLICT(vendor) DO UPDATE
            SET state='syncing', attempted_at=now(), product_generation=:generation
        """),
            {**params, "generation": selection.generation},
        )

    def enabled_now() -> bool:
        with engine.begin() as conn:
            return (bool(conn.scalar(text("SELECT enabled FROM cve_selection WHERE vendor=:vendor"), params))
                    and policy(conn, vendor).generation == selection.generation)

    try:
        catalog = retrieve_catalog() if retrieve_catalog else retrieve(vendor, keep_going=enabled_now,
                                                                       selection=selection)
        with engine.begin() as conn:
            # Operator may pause while a request is in flight; no new publication.
            if not conn.scalar(
                text("SELECT enabled FROM cve_selection WHERE vendor=:vendor FOR SHARE"), params
            ):
                conn.execute(
                    text("UPDATE vendor_catalog_snapshots SET state='paused' WHERE vendor=:vendor"), params
                )
                return False
            if policy(conn, vendor).generation != selection.generation:
                raise SourcePaused
            prior = conn.scalar(text("SELECT payload FROM vendor_catalog_snapshots WHERE vendor=:vendor"),
                                params)
            if vendor == "ubiquiti":
                network_lifecycle.retain_unifi_lifecycle(
                    catalog, prior, lambda family: selection.catalog_includes(vendor, family))
            catalog = retain_excluded_catalog(vendor, catalog, prior, selection)
            if vendor == "palo_alto":
                conn.execute(
                    text("SELECT public.seed_public_panos_models(CAST(:models AS jsonb))"),
                    {"models": json.dumps([model["name"] for model in catalog["models"]])},
                )
            else:
                families: dict[str, list[str]] = defaultdict(list)
                for model in catalog["models"]:
                    if selection.catalog_includes(vendor, model["product"]):
                        families[model["product"]].append(model["name"])
                for family, names in families.items():
                    conn.execute(
                        text(
                            "SELECT public.seed_public_network_models(:vendor,:family,CAST(:models AS jsonb))"
                        ),
                        {**params, "family": family, "models": json.dumps(names)},
                    )
            conn.execute(
                text("""
                UPDATE vendor_catalog_snapshots SET state='success', success_at=now(),
                payload=CAST(:data AS jsonb) WHERE vendor=:vendor
            """),
                {"data": json.dumps(catalog), **params},
            )
        print(
            vendor,
            "catalog refreshed:",
            len(catalog["models"]),
            "models,",
            len(catalog["releases"]),
            "documented releases",
            flush=True,
        )
        return True
    except Exception as exc:
        # Keep last-known-good payload; never expose raw HTTP/DB exception text.
        with engine.begin() as conn:
            enabled = conn.scalar(
                text("SELECT enabled FROM cve_selection WHERE vendor=:vendor FOR SHARE"), params
            )
            paused = not enabled or isinstance(exc, SourcePaused)
            conn.execute(
                text("UPDATE vendor_catalog_snapshots SET state=:state WHERE vendor=:vendor"),
                {**params, "state": "paused" if paused else "failed"},
            )
        if not paused:
            print("Catalog refresh failed:", type(exc).__name__, flush=True)
        else:
            print(vendor, "catalog paused; retained catalog preserved", flush=True)
        return False


def synchronize_hpe(engine: Engine, *, force: bool = False,
                    transport: httpx.BaseTransport | None = None) -> bool:
    from datetime import UTC, datetime

    def discover(cutoff: int, fetch: Callable[[str], bytes]) -> list[Summary]:
        rows = []
        for year in range(cutoff, datetime.now(UTC).year + 1):
            # Directory dates are file-modification metadata, not necessarily
            # publication dates. The immutable document supplies both dates.
            for url, token in hpe_aruba.index_observations(fetch(hpe_aruba.index_url(year)), year):
                rows.append(Summary(hpe_aruba.source_id(url), url, None, None, token))
        return rows

    def allowed(url: str) -> bool:
        return hpe_aruba.is_source(url) or url in {
            hpe_aruba.index_url(year)
            for year in range(datetime.now(UTC).year - 2, datetime.now(UTC).year + 1)
        }

    return synchronize_direct(engine, "hpe", discover, hpe_aruba.parse, allowed,
                              force=force, transport=transport)


def direct_loop(engine: Engine, stop: threading.Event, sync: Callable[[Engine], bool]) -> None:
    while not stop.is_set():
        try:
            sync(engine)
        except Exception as exc:
            # Do not log public response bodies, database credentials or private paths.
            print("Direct vendor synchronization failed:", type(exc).__name__, flush=True)
        stop.wait(10)


def main() -> None:
    engine = engine_from_env()
    stop = threading.Event()
    archive_thread = None
    direct_threads: list[threading.Thread] = []
    # Only one active catalog worker may take the lease. Public metadata only;
    # no customer inventory or tenant credential is passed to the HTTP client.
    try:
        with engine.connect() as leader:
            if not leader.scalar(text("SELECT pg_try_advisory_lock(1180126531, 1128354866)")):
                print("Another catalog worker holds the lease.", flush=True)
                return
            leader.commit()
            with engine.begin() as conn:
                conn.execute(
                    text(
                        "UPDATE vendor_catalog_snapshots c SET state=CASE WHEN s.enabled "
                        "THEN 'failed' ELSE 'paused' END, "
                        "attempted_at=now()-interval '16 minutes' FROM cve_selection s "
                        "WHERE c.vendor=s.vendor AND c.state='syncing'"
                    )
                )
            archive_thread = start_archive_worker(engine, stop)
            if archive_configured():
                for name, sync in (("hpe", synchronize_hpe), ("netgate", synchronize_netgate)):
                    thread = threading.Thread(target=direct_loop, args=(engine, stop, sync),
                                              daemon=True, name=f"{name}-public-advisories")
                    direct_threads.append(thread)
                    thread.start()
            while True:
                for vendor in VENDORS:
                    if vendor not in {"mikrotik", "netgate", "hpe"} or archive_configured():
                        synchronize(engine, vendor=vendor)
                time.sleep(10)
    finally:
        stop.set()
        if archive_thread is not None:
            archive_thread.join(timeout=1)
        for thread in direct_threads:
            thread.join(timeout=1)
        engine.dispose()


if __name__ == "__main__":
    main()

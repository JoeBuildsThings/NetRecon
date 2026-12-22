from concurrent.futures import ThreadPoolExecutor
import logging
import dns.resolver
import dns.reversename
from recon.logger import get_logger, log_event

logger = get_logger("netrecon.dns")


def _make_resolver() -> dns.resolver.Resolver:
    resolver = dns.resolver.Resolver(configure=False)
    resolver.nameservers = ["1.1.1.1", "8.8.8.8"]
    resolver.timeout = 1.2
    resolver.lifetime = 2.0
    return resolver


def _query_records(qname: str, rdtype: str) -> list[str] | None:
    """Return answer strings, [] when the name has no such record, or None when the lookup failed."""
    resolver = _make_resolver()
    try:
        answers = resolver.resolve(qname, rdtype)
        records: list[str] = []
        for rdata in answers:
            if rdtype == "TXT" and hasattr(rdata, "strings"):
                joined = "".join(
                    part.decode("utf-8", errors="ignore") if isinstance(part, bytes) else str(part)
                    for part in rdata.strings
                )
                records.append(joined)
            else:
                records.append(rdata.to_text().strip('"'))
        # Keep mail policies ahead of the cap, so a long TXT answer cannot hide them.
        records.sort(key=lambda rec: not rec.lower().startswith(("v=spf1", "v=dmarc1")))
        return records[:12]
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer) as exc:
        log_event(logger, logging.DEBUG, "dns_query_empty", qname=qname, rdtype=rdtype, error_type=type(exc).__name__)
        return []
    except Exception as exc:
        # Timeouts and unreachable resolvers say nothing about whether a record exists.
        log_event(logger, logging.DEBUG, "dns_query_failed", qname=qname, rdtype=rdtype, error_type=type(exc).__name__)
        return None


def _host_matches_suffix(hostname: str, suffixes: tuple[str, ...]) -> bool:
    clean = hostname.strip().rstrip(".").lower()
    if " " in clean:
        clean = clean.split()[-1].rstrip(".")
    return any(clean == suffix or clean.endswith(f".{suffix}") for suffix in suffixes)


def _dmarc_tags(records: list[str]) -> dict[str, str] | None:
    """Parse the first DMARC record in a TXT answer, or return None when there is none."""
    for rec in records:
        lower = rec.lower().strip()
        if not lower.startswith("v=dmarc1"):
            continue
        tags: dict[str, str] = {}
        for part in lower.split(";"):
            key, sep, value = part.partition("=")
            if sep:
                tags[key.strip()] = value.strip()
        return tags
    return None


def dmarc_parent_domains(host: str) -> list[str]:
    """Parent names that may publish a DMARC policy for host, nearest first.

    Follows the DNS tree walk in RFC 9989: names with eight or more labels jump to
    the last seven, so one scan never needs more than eight DMARC lookups in total. Bare top
    level domains are left out.
    """
    labels = host.strip(".").lower().split(".")
    start = max(1, len(labels) - 7)
    return [".".join(labels[i:]) for i in range(start, len(labels) - 1)]


def select_dmarc_record(
    host: str, own: list[str], parents: list[tuple[str, list[str]]]
) -> tuple[str, list[str]]:
    """Return (domain, records) for the DMARC policy that covers host.

    A record at the host itself always wins. Otherwise the record of the organizational
    domain applies. That is the domain marked psd=n, the name directly below a public suffix
    marked psd=y, or the highest name that publishes a record.
    """
    if _dmarc_tags(own) is not None:
        return host, own
    chosen: tuple[str, list[str]] = ("", [])
    below_has_record = False
    for name, recs in parents:
        tags = _dmarc_tags(recs)
        if tags is None:
            below_has_record = False
            continue
        if tags.get("psd") == "n":
            return name, recs
        if tags.get("psd") == "y":
            return chosen if below_has_record else (name, recs)
        chosen = (name, recs)
        below_has_record = True
    return chosen


def evaluate_dmarc_policy(
    dmarc_records: list[str], inherited: bool = False
) -> tuple[bool, str, str]:
    """Return (enforced, policy, summary) distinguishing p=none monitoring from active enforcement.

    When the record is inherited from a parent domain, its subdomain policy (sp) applies.
    """
    tags = _dmarc_tags(dmarc_records)
    if tags is None:
        return False, "missing", "Missing DMARC record"
    policy = tags.get("p", "none")
    if inherited:
        policy = tags.get("sp", policy)
    if policy in {"reject", "quarantine"}:
        return True, policy, f"Enforced (p={policy})"
    return False, policy, f"Monitoring only (p={policy})"


def evaluate_spf_policy(txt_records: list[str]) -> tuple[bool, str]:
    for rec in txt_records:
        lower = rec.lower().strip()
        if not lower.startswith("v=spf1"):
            continue
        tokens = lower.split()
        if "+all" in tokens or "all" in tokens:
            return False, "Insecure (+all allows any sender)"
        if "-all" in tokens:
            return True, "Strict fail (-all)"
        if "~all" in tokens:
            return True, "Soft fail (~all)"
        if "?all" in tokens:
            return False, "Neutral (?all)"
        return True, "Configured"
    return False, "Missing SPF record"


def fingerprint_providers(
    ns_records: list[str],
    mx_records: list[str],
    txt_records: list[str],
    dmarc_records: list[str],
    failed: frozenset[str] = frozenset(),
    dmarc_inherited: bool = False,
) -> dict:
    dns_provider = "Custom / Other"
    if any(_host_matches_suffix(ns, ("cloudflare.com",)) for ns in ns_records):
        dns_provider = "Cloudflare DNS"
    elif any(_host_matches_suffix(ns, ("awsdns-00.com", "awsdns-01.org", "awsdns-02.net", "awsdns-03.co.uk")) or ".awsdns-" in ns.lower() for ns in ns_records):
        dns_provider = "AWS Route 53"
    elif any(_host_matches_suffix(ns, ("vercel-dns.com",)) for ns in ns_records):
        dns_provider = "Vercel DNS"
    elif any(_host_matches_suffix(ns, ("googledomains.com", "google.com")) for ns in ns_records):
        dns_provider = "Google Cloud DNS"
    elif any(_host_matches_suffix(ns, ("azure-dns.com", "azure-dns.net", "azure-dns.org", "azure-dns.info")) for ns in ns_records):
        dns_provider = "Azure DNS"
    elif any(_host_matches_suffix(ns, ("digitalocean.com",)) for ns in ns_records):
        dns_provider = "DigitalOcean DNS"
    elif any(_host_matches_suffix(ns, ("registrar-servers.com", "namecheaphosting.com")) for ns in ns_records):
        dns_provider = "Namecheap DNS"

    mail_provider = "None / Self hosted"
    if any(_host_matches_suffix(mx, ("google.com", "googlemail.com")) for mx in mx_records):
        mail_provider = "Google Workspace"
    elif any(_host_matches_suffix(mx, ("outlook.com", "protection.outlook.com")) for mx in mx_records):
        mail_provider = "Microsoft 365"
    elif any(_host_matches_suffix(mx, ("zoho.com", "zoho.eu", "zoho.in")) for mx in mx_records):
        mail_provider = "Zoho Mail"
    elif any(_host_matches_suffix(mx, ("protonmail.ch", "proton.ch")) for mx in mx_records):
        mail_provider = "Proton Mail"
    elif any(_host_matches_suffix(mx, ("mxroute.com",)) for mx in mx_records):
        mail_provider = "MXroute"
    elif any(_host_matches_suffix(mx, ("improvmx.com",)) for mx in mx_records):
        mail_provider = "ImprovMX"
    elif mx_records:
        mail_provider = mx_records[0].split()[-1].rstrip(".")

    if "TXT" in failed and not txt_records:
        spf_ok, spf_status = False, "Unavailable"
    else:
        spf_ok, spf_status = evaluate_spf_policy(txt_records)
    if "DMARC" in failed and not dmarc_records:
        dmarc_enforced, dmarc_policy, dmarc_status = False, "unavailable", "Unavailable"
    else:
        dmarc_enforced, dmarc_policy, dmarc_status = evaluate_dmarc_policy(
            dmarc_records, inherited=dmarc_inherited
        )

    if ns_records:
        dns_provider_label = dns_provider
    else:
        dns_provider_label = "Unavailable" if "NS" in failed else "No NS at this name"
    if mx_records:
        mail_provider_label = mail_provider
    else:
        mail_provider_label = "Unavailable" if "MX" in failed else "No MX Records"

    return {
        "dns_provider": dns_provider_label,
        "mail_provider": mail_provider_label,
        "spf_configured": spf_ok,
        "spf_status": spf_status,
        "dmarc_configured": dmarc_enforced,
        "dmarc_policy": dmarc_policy,
        "dmarc_status": dmarc_status,
    }


def resolve_dns_intel(host: str, primary_ip: str, is_ip: bool) -> dict:
    """Resolve DNS records, reverse PTR, and mail posture concurrently."""
    rev_name = ""
    try:
        rev_name = str(dns.reversename.from_address(primary_ip))
    except Exception:
        rev_name = ""

    if is_ip:
        ptr_records = [r.rstrip(".") for r in (_query_records(rev_name, "PTR") or [])] if rev_name else []
        return {
            "ptr": ptr_records,
            "records": {
                "A": [primary_ip] if ":" not in primary_ip else [],
                "AAAA": [primary_ip] if ":" in primary_ip else [],
            },
            "posture": {
                "dns_provider": "N/A (Direct IP)",
                "mail_provider": "N/A (Direct IP)",
                "spf_configured": False,
                "spf_status": "N/A",
                "dmarc_configured": False,
                "dmarc_policy": "n/a",
                "dmarc_status": "N/A",
                "dmarc_domain": "",
            },
        }

    queries = {
        "PTR": (rev_name, "PTR"),
        "A": (host, "A"),
        "AAAA": (host, "AAAA"),
        "CNAME": (host, "CNAME"),
        "MX": (host, "MX"),
        "NS": (host, "NS"),
        "TXT": (host, "TXT"),
        "DMARC": (f"_dmarc.{host}", "TXT"),
    }
    parents = dmarc_parent_domains(host)
    for name in parents:
        queries[f"DMARC:{name}"] = (f"_dmarc.{name}", "TXT")

    raw_results: dict[str, list[str]] = {}
    dmarc_records: list[str]
    failed: set[str] = set()
    with ThreadPoolExecutor(max_workers=len(queries)) as pool:
        futures = {
            key: pool.submit(_query_records, qname, rdtype)
            for key, (qname, rdtype) in queries.items()
            if qname
        }
        for key, fut in futures.items():
            try:
                result = fut.result(timeout=2.5)
            except Exception:
                result = None
            if result is None:
                failed.add(key)
                result = []
            raw_results[key] = result

    ptr_records = [r.rstrip(".") for r in raw_results.get("PTR", [])]
    records = {
        "A": raw_results.get("A", []),
        "AAAA": raw_results.get("AAAA", []),
        "CNAME": [r.rstrip(".") for r in raw_results.get("CNAME", [])],
        "MX": [r.rstrip(".") for r in raw_results.get("MX", [])],
        "NS": [r.rstrip(".") for r in raw_results.get("NS", [])],
        "TXT": raw_results.get("TXT", []),
    }
    dmarc_domain, dmarc_records = "", []
    # If the lookup at the host itself failed, a parent policy cannot be assumed to apply.
    if "DMARC" not in failed:
        dmarc_domain, dmarc_records = select_dmarc_record(
            host,
            raw_results["DMARC"],
            [(name, raw_results[f"DMARC:{name}"]) for name in parents],
        )
    # If a parent lookup failed, "missing" cannot be claimed.
    if any(key.startswith("DMARC:") for key in failed):
        failed.add("DMARC")
    if dmarc_records:
        records["DMARC"] = dmarc_records

    posture = fingerprint_providers(
        records["NS"],
        records["MX"],
        records["TXT"],
        dmarc_records,
        frozenset(failed),
        dmarc_inherited=bool(dmarc_domain) and dmarc_domain != host,
    )
    posture["dmarc_domain"] = dmarc_domain

    return {
        "ptr": ptr_records,
        "records": records,
        "posture": posture,
    }

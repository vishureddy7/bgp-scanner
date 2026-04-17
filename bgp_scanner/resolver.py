"""
resolver.py — Resolves domain / IP → prefix → ASN

All lookups use standard WHOIS protocol (RFC 3912) — no REST APIs.

Resolution chain:
  domain  →  IP       (socket.getaddrinfo  — DNS)
  IP      →  ASN/prefix  (whois.cymru.com:43 — Team Cymru bulk whois)
  ASN     →  prefixes    (whois.radb.net:43   — RADB !g query)
"""

import socket
import ipaddress


CYMRU_HOST  = "whois.cymru.com"
RADB_HOST   = "whois.radb.net"
WHOIS_PORT  = 43
TIMEOUT     = 10


class ResolverError(Exception):
    pass


# ------------------------------------------------------------------ #
# Low-level whois socket                                               #
# ------------------------------------------------------------------ #

def _whois(host: str, query: str, timeout: int = TIMEOUT) -> str:
    """Send a raw whois query and return the response string."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect((host, WHOIS_PORT))
        s.sendall((query + "\r\n").encode("utf-8"))
        chunks = []
        while True:
            chunk = s.recv(4096)
            if not chunk:
                break
            chunks.append(chunk)
        s.close()
        return b"".join(chunks).decode("utf-8", errors="ignore")
    except socket.timeout:
        raise ResolverError(f"Whois timeout connecting to {host}")
    except OSError as e:
        raise ResolverError(f"Whois socket error ({host}): {e}")


# ------------------------------------------------------------------ #
# Public resolvers                                                     #
# ------------------------------------------------------------------ #

def resolve_domain_to_ip(domain: str) -> str:
    """Resolve a domain name to its first IPv4 address via DNS."""
    try:
        results = socket.getaddrinfo(domain, None, socket.AF_INET)
        if not results:
            raise ResolverError(f"No IPv4 address found for domain: {domain}")
        return results[0][4][0]
    except socket.gaierror as e:
        raise ResolverError(f"DNS resolution failed for '{domain}': {e}")


def resolve_ip_to_prefix_asn(ip: str, timeout: int = TIMEOUT) -> dict:
    """
    Map an IP address to its BGP prefix and origin ASN using Team Cymru whois.

    Whois server : whois.cymru.com:43
    Query format : begin / verbose / <ip> / end
    Response cols: AS | IP | BGP Prefix | CC | Registry | Allocated | AS Name

    Returns:
        {
            "ip":      str,
            "prefix":  str,
            "asn":     int,
            "as_name": str,
            "country": str,
            "rir":     str,
        }
    """
    _validate_ip(ip)

    raw = _whois(CYMRU_HOST, f"begin\nverbose\n{ip}\nend", timeout=timeout)

    for line in raw.splitlines():
        line = line.strip()
        if "|" not in line:
            continue
        # Skip header and comment lines
        if line.startswith("AS") or line.startswith("Bulk") or "Queried" in line:
            continue
        parts = [p.strip() for p in line.split("|")]
        if len(parts) < 7:
            continue
        try:
            asn_raw = parts[0].lstrip("AS").strip()
            if not asn_raw or asn_raw == "NA":
                continue
            prefix = parts[2] if parts[2] and parts[2] != "NA" else f"{ip}/32"
            return {
                "ip":      ip,
                "prefix":  prefix,
                "asn":     int(asn_raw),
                "as_name": parts[6] if len(parts) > 6 else "Unknown",
                "country": parts[3],
                "rir":     parts[4],
            }
        except (ValueError, IndexError):
            continue

    raise ResolverError(
        f"Team Cymru returned no usable BGP data for IP: {ip}. "
        "The address may be unrouted or the whois service is temporarily unavailable."
    )


def resolve_asn_to_prefixes(asn: int, timeout: int = TIMEOUT) -> list[dict]:
    """
    Get all IPv4 prefixes registered for an ASN via RADB whois !g query.

    Whois server : whois.radb.net:43
    Query        : !gAS<asn>
    Response     : space-separated CIDR prefixes

    Returns list of:
        {
            "prefix":     str,
            "ip_version": int,
            "name":       str,
            "country":    str,
        }
    """
    raw = _whois(RADB_HOST, f"!gAS{asn}", timeout=timeout)

    prefixes = []
    for line in raw.splitlines():
        line = line.strip()
        # Skip empty lines and RADB response metadata
        if not line or line.startswith("%") or line.startswith("A") or line.startswith("C"):
            continue
        for token in line.split():
            try:
                net = ipaddress.ip_network(token, strict=False)
                if net.version == 4:
                    prefixes.append({
                        "prefix":     token,
                        "ip_version": 4,
                        "name":       "",
                        "country":    "",
                    })
            except ValueError:
                pass

    # Deduplicate while preserving order
    seen  = set()
    dedup = []
    for p in prefixes:
        if p["prefix"] not in seen:
            seen.add(p["prefix"])
            dedup.append(p)

    return dedup


def resolve_target(args, timeout: int = TIMEOUT) -> dict:
    """
    Top-level resolver. Takes parsed CLI args, returns a normalised target dict.

    Always returns:
        {
            "input_type":   "domain" | "ip" | "prefix" | "asn",
            "domain":       str | None,
            "ip":           str | None,
            "prefix":       str | None,
            "asn":          int | None,
            "as_name":      str,
            "country":      str,
            "rir":          str,
            "all_prefixes": list[dict],
        }
    """
    result = {
        "input_type":   "",
        "domain":       None,
        "ip":           None,
        "prefix":       None,
        "asn":          None,
        "as_name":      "Unknown",
        "country":      "",
        "rir":          "",
        "all_prefixes": [],
    }

    # --- ASN input ---
    if args.asn:
        result["input_type"]   = "asn"
        result["asn"]          = args.asn
        result["all_prefixes"] = resolve_asn_to_prefixes(args.asn, timeout)
        if result["all_prefixes"]:
            result["prefix"] = result["all_prefixes"][0]["prefix"]
        return result

    # --- Prefix input ---
    if args.prefix:
        result["input_type"] = "prefix"
        result["prefix"]     = args.prefix
        network = ipaddress.ip_network(args.prefix, strict=False)
        result["ip"] = str(network.network_address)
        info = resolve_ip_to_prefix_asn(result["ip"], timeout)
        result.update({k: info[k] for k in ("asn", "as_name", "country", "rir")})
        return result

    # --- Domain or IP input ---
    raw = args.target
    try:
        ipaddress.ip_address(raw)
        is_ip = True
    except ValueError:
        is_ip = False

    if is_ip:
        result["input_type"] = "ip"
        result["ip"]         = raw
    else:
        result["input_type"] = "domain"
        result["domain"]     = raw
        result["ip"]         = resolve_domain_to_ip(raw)

    info = resolve_ip_to_prefix_asn(result["ip"], timeout)
    result.update(info)
    return result


# ------------------------------------------------------------------ #
# Helpers                                                             #
# ------------------------------------------------------------------ #

def _validate_ip(ip: str):
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        raise ResolverError(f"Invalid IP address: {ip}")    
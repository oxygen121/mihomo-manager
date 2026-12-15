"""Deployment-controlled outbound URL policies, shared by REST and WebSocket."""
import ipaddress, os, re
from urllib.parse import urlsplit


def parse_url(url, schemes=('http','https')):
    if not isinstance(url,str) or len(url)>4096 or any(ch.isspace() or ord(ch)<32 or ord(ch)==127 for ch in url) or '\\' in url:
        raise ValueError('Invalid URL')
    p=urlsplit(url)
    if p.scheme not in schemes or not p.hostname or p.username is not None or p.password is not None or '%' in p.netloc or (p.port is not None and not 0<p.port<=65535):
        raise ValueError('Invalid URL')
    return p


def hosts(name):
    return {x.strip().lower() for x in os.getenv(name,'').split(',') if x.strip()}


def safe_host(host):
    if not host or host.endswith('.') or host.lower()=='localhost' or host.lower().endswith('.localhost'):return False
    try: ip=ipaddress.ip_address(host)
    except ValueError:
        # Reject ambiguous numeric spellings (e.g. integer or hexadecimal IPv4).
        return bool(re.fullmatch(r'[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+',host)) and not all(re.fullmatch(r'(?:[0-9]+|0x[0-9a-f]+)',x,re.I) for x in host.split('.'))
    return not (ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified or ip.is_reserved or getattr(ip,'ipv4_mapped',None) or getattr(ip,'sixtofour',None) or getattr(ip,'teredo',None))


def management_allowed(url):
    """Require literal IPs with CIDRs; otherwise explicitly trust named devices."""
    try:
        p=parse_url(url)
        if p.path not in ('','/') or p.query or p.fragment or not safe_host(p.hostname):return False
        raw=os.getenv('MANAGEMENT_CIDRS','').strip()
        if raw:
            ip=ipaddress.ip_address(p.hostname)
            return any(ip in ipaddress.ip_network(n.strip(),strict=False) for n in raw.split(','))
        try: ipaddress.ip_address(p.hostname); return True
        except ValueError:return p.hostname in hosts('MANAGEMENT_ALLOWED_HOSTS')
    except ValueError:return False


def oidc_allowed(url):
    try:
        p=parse_url(url)
        allowed=hosts('OIDC_ALLOWED_HOSTS')
        return safe_host(p.hostname) and (not allowed or p.hostname in allowed)
    except ValueError:return False


def source_allowed(url):
    try:
        p=parse_url(url,('https',))
        return not p.fragment and p.port in (None,443) and safe_host(p.hostname) and p.hostname in ({'raw.githubusercontent.com'} | hosts('SOURCE_ALLOWED_HOSTS'))
    except ValueError:return False


def probe_allowed(url):
    """A probe is performed by a remote router; trust only deployment-approved hosts."""
    try:
        p=parse_url(url,('https',))
        return not p.fragment and p.port in (None,443) and safe_host(p.hostname) and p.hostname in ({'www.gstatic.com','www.youtube.com','www.cloudflare.com'} | hosts('PROBE_ALLOWED_HOSTS'))
    except ValueError:return False

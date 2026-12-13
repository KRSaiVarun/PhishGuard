import ipaddress, re
from urllib.parse import urlparse, unquote
WORDS = {"login","verify","account","secure","update","password","bank","billing","wallet","signin","confirm","support","reset","credential","authenticate"}
def normalize_url(raw):
    value=(raw or "").strip()
    if not value: raise ValueError("URL is empty")
    if any(ord(char) < 32 for char in value): raise ValueError("URL contains control characters")
    if not re.match(r"^[a-z][a-z0-9+.-]*://", value, re.I): value="http://"+value
    try:
        p=urlparse(value)
        if p.scheme.lower() not in {"http","https"}: raise ValueError("Only HTTP and HTTPS URLs are supported")
        if not p.hostname: raise ValueError("URL must contain a hostname")
        p.port
    except ValueError as exc:
        raise ValueError(f"Invalid URL: {exc}") from exc
    return value
def extract_features(raw):
    url=normalize_url(raw); p=urlparse(url); host=(p.hostname or "").lower()
    try: ipaddress.ip_address(host); is_ip=1
    except ValueError: is_ip=0
    labels=host.split("."); low=unquote(url).lower()
    try: has_port=int(p.port is not None)
    except ValueError as exc: raise ValueError(f"Invalid URL port: {exc}") from exc
    return {"url_length":len(url),"host_length":len(host),"path_length":len(p.path),
      "query_length":len(p.query),"dot_count":host.count("."),"hyphen_count":host.count("-"),
      "at_count":url.count("@"),"digit_count":sum(c.isdigit() for c in url),
      "https":int(p.scheme=="https"),"ip_host":is_ip,
      "subdomain_count":max(0,len(labels)-2),"has_port":has_port,
      "has_fragment":int(bool(p.fragment)),"suspicious_word_count":sum(w in low for w in WORDS),
      "has_punycode":int("xn--" in host),"has_encoded_chars":int("%" in url)}

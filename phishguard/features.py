import ipaddress, re
from urllib.parse import urlparse, unquote
WORDS = {"login","verify","account","secure","update","password","bank","billing","wallet","signin","confirm","support","reset","credential","authenticate"}
def normalize_url(raw):
    value=(raw or "").strip()
    if not value: raise ValueError("URL is empty")
    if not re.match(r"^https?://", value, re.I): value="http://"+value
    p=urlparse(value)
    if not p.hostname: raise ValueError("URL must contain a hostname")
    return value
def extract_features(raw):
    url=normalize_url(raw); p=urlparse(url); host=(p.hostname or "").lower()
    try: ipaddress.ip_address(host); is_ip=1
    except ValueError: is_ip=0
    labels=host.split("."); low=unquote(url).lower()
    return {"url_length":len(url),"host_length":len(host),"path_length":len(p.path),
      "query_length":len(p.query),"dot_count":host.count("."),"hyphen_count":host.count("-"),
      "at_count":url.count("@"),"digit_count":sum(c.isdigit() for c in url),
      "https":int(p.scheme=="https"),"ip_host":is_ip,
      "subdomain_count":max(0,len(labels)-2),"has_port":int(p.port is not None),
      "has_fragment":int(bool(p.fragment)),"suspicious_word_count":sum(w in low for w in WORDS),
      "has_punycode":int("xn--" in host),"has_encoded_chars":int("%" in url)}

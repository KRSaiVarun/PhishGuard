import socket, ssl, requests
from datetime import datetime, timezone
from urllib.parse import urlparse
from .features import normalize_url, extract_features
URLHAUS="https://urlhaus-api.abuse.ch/v1/url/"
def domain_ssl(url, timeout=4):
    p=urlparse(normalize_url(url)); host=p.hostname
    out={"host":host,"dns":[],"ssl":None,"notes":[]}
    try:
        out["dns"]=sorted({x[4][0] for x in socket.getaddrinfo(host,None,type=socket.SOCK_STREAM)})
    except OSError as e: out["notes"].append(f"DNS lookup failed: {e}")
    if p.scheme=="https":
        try:
            ctx=ssl.create_default_context()
            with socket.create_connection((host,p.port or 443),timeout=timeout) as s:
                with ctx.wrap_socket(s,server_hostname=host) as t:
                    out["ssl"]={"verified":True,"tls_version":t.version(),"expires":t.getpeercert().get("notAfter")}
        except Exception as e: out["ssl"]={"verified":False,"error":str(e)}
    else: out["notes"].append("URL does not use HTTPS.")
    return out
def urlhaus(url, timeout=8):
    try:
        r=requests.post(URLHAUS,data={"url":normalize_url(url)},headers={"User-Agent":"PhishGuard-MCA-Project/1.0"},timeout=timeout)
        r.raise_for_status(); d=r.json()
        return {"available":True,"query_status":d.get("query_status"),"url_status":d.get("url_status"),"threat":d.get("threat"),"tags":d.get("tags") or []}
    except Exception as e: return {"available":False,"error":str(e)}
def scan_url(url, model=None, do_intel=True):
    u=normalize_url(url); f=extract_features(u); ml=None
    if model is not None:
        pred=int(model.predict([f])[0]); probs=model.predict_proba([f])[0]; classes=list(model.classes_)
        ml={"prediction":"PHISHING" if pred==1 else "LEGITIMATE","phishing_probability":round(float(probs[classes.index(1)]),4) if 1 in classes else None}
    dom=domain_ssl(u); intel=urlhaus(u) if do_intel else {"available":False,"skipped":True}
    score=0; reasons=[]
    if ml and ml["prediction"]=="PHISHING": score+=int((ml["phishing_probability"] or .5)*55); reasons.append("ML model classified URL as phishing.")
    if f["ip_host"]: score+=20; reasons.append("Hostname is an IP address.")
    if f["at_count"]: score+=15; reasons.append("URL contains @ character.")
    if not f["https"]: score+=5; reasons.append("URL does not use HTTPS.")
    if f["suspicious_word_count"]>=2: score+=10; reasons.append("Several credential-related keywords appear.")
    if intel.get("query_status")=="ok": score+=45; reasons.append("URLhaus reports this URL as known malicious.")
    score=min(score,100)
    return {"scanned_at":datetime.now(timezone.utc).isoformat(),"url":u,
      "verdict":"HIGH RISK" if score>=60 else "SUSPICIOUS" if score>=30 else "LOW SIGNAL",
      "risk_score":score,"reasons":reasons,"features":f,"machine_learning":ml,
      "domain_ssl":dom,"threat_intelligence":intel,
      "disclaimer":"A low score is not proof that a URL is safe."}

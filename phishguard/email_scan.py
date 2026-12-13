from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from pathlib import Path
import re
from .analyzer import scan_url
URL_RE=re.compile(r"https?://[^\s<>\"]+",re.I)
URGENT=("urgent","immediately","verify your account","password expires","payment failed","suspended","click here","limited time")
def scan_email(path, model=None, do_intel=True):
    msg=BytesParser(policy=policy.default).parsebytes(Path(path).read_bytes())
    sender=parseaddr(msg.get("From",""))[1]; reply=parseaddr(msg.get("Reply-To",""))[1]
    subject=str(msg.get("Subject","")); parts=[]
    for part in msg.walk():
        if part.get_content_type()=="text/plain":
            try: parts.append(part.get_content())
            except Exception: pass
    body="\n".join(parts); text=(subject+"\n"+body).lower()
    urls=list(dict.fromkeys(URL_RE.findall(body))); flags=[]
    if reply and sender and reply.split("@")[-1].lower()!=sender.split("@")[-1].lower(): flags.append("Reply-To domain differs from From domain.")
    if any(x in text for x in URGENT): flags.append("Urgency or credential-pressure language detected.")
    auth=str(msg.get("Authentication-Results","")).lower()
    if "spf=fail" in auth or "spf=softfail" in auth: flags.append("SPF failure/soft failure stated in Authentication-Results.")
    if "dmarc=fail" in auth: flags.append("DMARC failure stated in Authentication-Results.")
    if not sender: flags.append("Sender address missing or unparseable.")
    results=[]
    for u in urls[:20]:
        try: results.append(scan_url(u,model,do_intel))
        except ValueError: flags.append("An extracted URL could not be parsed.")
    risk=min(100,len(flags)*15+sum(x["risk_score"] for x in results)//max(1,len(results)))
    return {"file":str(path),"from":sender,"reply_to":reply,"subject":subject,
      "verdict":"HIGH RISK" if risk>=60 else "SUSPICIOUS" if risk>=30 else "LOW SIGNAL",
      "risk_score":risk,"flags":flags,"urls_found":results,
      "note":"Email authentication headers may be absent or forged; absence is not proof of legitimacy."}

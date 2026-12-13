import argparse, json
from pathlib import Path
from rich.console import Console
from rich.panel import Panel
from .analyzer import scan_url
from .email_scan import scan_email
from .model import train_model,load_model
from .report import save_report
c=Console()
def show(r):
    c.print(Panel.fit(f"[bold]Verdict:[/bold] {r['verdict']}\n[bold]Risk:[/bold] {r['risk_score']}/100",title="PhishGuard"))
    for k in ("reasons","flags"):
        for x in r.get(k,[]): c.print(" • "+x)
    for k in ("machine_learning","domain_ssl","threat_intelligence"):
        if r.get(k) is not None: c.print(f"[bold]{k}[/bold]: "+json.dumps(r[k],indent=2))
    if r.get("urls_found"): c.print(f"Embedded URL scans: {len(r['urls_found'])}")
def main():
    p=argparse.ArgumentParser(prog="phishguard",description="Defensive phishing analysis CLI")
    s=p.add_subparsers(dest="cmd",required=True)
    t=s.add_parser("train"); t.add_argument("--dataset",default="data/demo_urls.csv")
    u=s.add_parser("scan-url"); u.add_argument("url"); u.add_argument("--no-intel",action="store_true")
    e=s.add_parser("scan-email"); e.add_argument("file"); e.add_argument("--no-intel",action="store_true")
    a=p.parse_args()
    if a.cmd=="train": train_model(a.dataset); return
    model=load_model()
    if model is None: c.print("[yellow]No model yet. Run: python -m phishguard.cli train[/yellow]")
    if a.cmd=="scan-url": r=scan_url(a.url,model,not a.no_intel); show(r); c.print("Report:",save_report(r,"url"))
    if a.cmd=="scan-email":
        if not Path(a.file).is_file(): raise SystemExit("Email file not found")
        r=scan_email(a.file,model,not a.no_intel); show(r); c.print("Report:",save_report(r,"email"))
if __name__=="__main__": main()

import json
from pathlib import Path
from datetime import datetime
def save_report(data,prefix="scan"):
    Path("reports").mkdir(exist_ok=True)
    p=Path("reports")/f"{prefix}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
    p.write_text(json.dumps(data,indent=2,ensure_ascii=False),encoding="utf-8")
    return str(p)

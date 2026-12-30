from .review import run_review, report_json, report_html, compare
from .scope import ScopeError
import argparse
from pathlib import Path
import json
import sys

def main():
    p=argparse.ArgumentParser(description="Ayamil read-only public website posture review")
    p.add_argument("--url", help="Public owner-authorized HTTPS document; otherwise uses synthetic fixture.")
    p.add_argument("--authorized",action="store_true",help="Confirm that you own or are authorized to review this specific origin.")
    p.add_argument("--json",type=Path,help="Export redacted JSON.")
    p.add_argument("--html",type=Path,help="Export redacted HTML.")
    p.add_argument("--gui", action="store_true", help="Start the native local console.")
    p.add_argument("--compare", nargs=2, metavar=("BEFORE","AFTER"),type=Path)
    args=p.parse_args()
    try:
        if args.gui:
            from .gui import main as gui
            gui()
            return 0
        if args.compare:
            items=[]
            for path in args.compare:
                if path.stat().st_size>2*1024*1024: raise ValueError("Report too large.")
                items.append(json.loads(path.read_text(encoding="utf-8")))
            print(json.dumps(compare(*items),indent=2))
            return 0
        r=run_review(args.url or "",authorized=args.authorized,demo=args.url is None,progress=lambda m:print(m,file=sys.stderr))
        if args.json: args.json.write_text(report_json(r),encoding="utf-8")
        if args.html: args.html.write_text(report_html(r),encoding="utf-8")
        if not args.json and not args.html: print(report_json(r))
        return 0 if r["status"]=="complete" else 2
    except (ScopeError,ValueError,OSError,KeyError,TypeError) as exc:
        print("Review could not finish. Check authorized URL or report format.", file=sys.stderr)
        return 2

if __name__=="__main__":
    raise SystemExit(main())

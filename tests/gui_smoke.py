"""Run native Tk smoke test only on an available display, using synthetic fixtures."""
import time
from auditor.gui import Console
def main():
    app=Console();app.update()
    try:
        app.demo.set(False);app.toggle_mode();app.start()
        assert app.status.get()=="OWNER AUTHORIZATION REQUIRED"
        app.demo.set(True);app.toggle_mode();app.start_btn.invoke()
        limit=time.monotonic()+8
        while app.busy and time.monotonic()<limit:
            app.update(); time.sleep(.04)
        assert app.report and app.report["status"]=="complete"
        assert len(app.report["findings"])>=45
        assert app.json_btn["state"]=="normal"
        assert app.html_btn["state"]=="normal"
        assert "COMPLETE" in app.status.get()
        assert "CSP" in app.results.get("1.0","end")
        assert "Backend" in app.report_box.get("1.0","end")
        app.set_full(True);app.update();app.set_full(False);app.update()
        print("Native GUI synthetic review, scope gating, report controls, fullscreen: PASS")
    finally:app.destroy()
if __name__=="__main__":main()

"""Run native Tk smoke test only on an available display, using synthetic fixtures."""
import time
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from auditor.gui import Console
from auditor.review import report_json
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
        with TemporaryDirectory() as tmp:
            valid=Path(tmp)/"valid.json"
            invalid=Path(tmp)/"invalid.json"
            valid.write_text(report_json(app.report), encoding="utf-8")
            invalid.write_text('{"schema":1,"schema":2}', encoding="utf-8")
            with patch("auditor.gui.filedialog.askopenfilenames",return_value=[str(valid),str(valid)]), patch(
                "auditor.gui.messagebox.showerror"
            ) as error:
                app.diff()
                app.update()
                error.assert_not_called()
            previous=app.report_box.get("1.0","end")
            assert "No aggregate check-state changes." in previous
            with patch("auditor.gui.filedialog.askopenfilenames",return_value=[str(valid),str(invalid)]), patch(
                "auditor.gui.messagebox.showerror"
            ) as error:
                app.diff()
                app.update()
                error.assert_called_once()
            assert app.report_box.get("1.0","end")==previous
        app.set_full(True);app.update();app.set_full(False);app.update()
        print("Native GUI synthetic review, scope gating, report controls, valid/invalid offline comparison, fullscreen: PASS")
    finally:app.destroy()
if __name__=="__main__":main()

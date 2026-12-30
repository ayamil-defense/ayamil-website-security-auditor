"""Native V7-style console; no service port or external UI dependencies."""
from __future__ import annotations
from collections import deque
import json
from pathlib import Path
import queue
import threading
import tkinter as tk
from tkinter import ttk, filedialog, messagebox
from .review import run_review, report_json, report_html, compare
from .scope import ScopeError, canonical
from .telemetry import Monitor

BG="#05090E"; PANEL="#131C26"; SIDE="#04080E"; TERM="#050910"
LINE="#485764"; CYAN="#27E8D5"; FG="#E8F0F5"; DIM="#94ABC2"; GREEN="#6AFB9D"; AMBER="#F6C65A"; PINK="#FF526B"
MONO=("Cascadia Mono",10); LABEL=("Segoe UI",10)


class Console(tk.Tk):
    def __init__(self):
        super().__init__()
        # Explicit logical-pixel sizing avoids font clipping under Windows high-DPI scaling.
        self.tk.call("tk", "scaling", 1.333333)
        self.title("Local console | Ayamil Defense")
        self.monitor=Monitor()
        style=ttk.Style(self);style.theme_use("clam")
        style.configure("Console.Vertical.TScrollbar",background=LINE,troughcolor=TERM,arrowcolor=DIM,bordercolor=TERM,lightcolor=LINE,darkcolor=LINE,width=12)
        self.configure(bg=BG)
        self.geometry("1440x830")
        self.minsize(850,550)
        self.queue=queue.Queue()
        self.stop=threading.Event()
        self.report=None
        self.busy=False
        self.full=False
        self.metrics={}
        self.charts={}
        self.series={}
        self.target=tk.StringVar(value="https://")
        self.permit=tk.BooleanVar(value=False)
        self.demo=tk.BooleanVar(value=True)
        self.status=tk.StringVar(value="READY / SYNTHETIC FIXTURE")
        self.bind("<F11>",self.fullscreen)
        self.bind("<Escape>",lambda _:self.set_full(False))
        self.protocol("WM_DELETE_WINDOW",self.close)
        self.build()
        self.after(100,self.poll)
        self.after(400,self.telemetry)

    def set_full(self,value):
        self.full=value
        self.attributes("-fullscreen",value)
    def fullscreen(self,_=None):
        self.set_full(not self.full)
    def label(self,parent,text,fg=FG,bg=BG,font=LABEL,**kwargs):
        return tk.Label(parent,text=text,fg=fg,bg=bg,font=font,anchor="w",**kwargs)
    def panel(self,parent,color=LINE):
        return tk.Frame(parent,bg=TERM,highlightbackground=color,highlightcolor=color,highlightthickness=1)
    def button(self,parent,title,action,accent=FG):
        return tk.Button(parent,text=title,command=action,bg=PANEL,fg=accent,activebackground=LINE,
            activeforeground=FG,relief="flat",borderwidth=0,font=("Segoe UI",10,"bold"),padx=10,pady=7,
            cursor="hand2",highlightthickness=0,disabledforeground="#637080")
    def textpane(self,parent,title,sub,accent=CYAN,chart=False):
        frame=self.panel(parent,accent if accent==PINK else LINE)
        bar=tk.Frame(frame,bg=PANEL)
        bar.pack(fill="x",padx=1,pady=1)
        self.label(bar,title,accent,PANEL,("Segoe UI",11,"bold")).pack(side="left",padx=9,pady=7)
        self.label(bar,sub,DIM,PANEL,("Cascadia Mono",9)).pack(side="right",padx=8)
        inner=tk.Frame(frame,bg=TERM);inner.pack(fill="both",expand=True,padx=4,pady=4)
        scroll=ttk.Scrollbar(inner,orient="vertical",style="Console.Vertical.TScrollbar")
        scroll.pack(side="right",fill="y")
        box=tk.Text(inner,bg=TERM,fg=FG,font=MONO,wrap="word",relief="flat",bd=0,padx=6,pady=5,
                    yscrollcommand=scroll.set,height=5,width=1,state="disabled",selectbackground="#305468",insertbackground=FG)
        scroll.configure(command=box.yview)
        box.pack(fill="both",expand=True)
        for tag,c in (("cyan",CYAN),("green",GREEN),("amber",AMBER),("pink",PINK),("dim",DIM),("fg",FG)):
            box.tag_configure(tag,foreground=c)
        return frame,box
    def log(self,box,text,tag="fg"):
        box.configure(state="normal")
        box.insert("end",text.rstrip()+"\n",tag)
        box.see("end");box.configure(state="disabled")
    def clear(self,box):
        box.configure(state="normal");box.delete("1.0","end");box.configure(state="disabled")
    def graph(self, parent,key,h=18):
        c=tk.Canvas(parent,height=h,bg=TERM,bd=0,highlightthickness=0,width=1)
        c.pack(fill="x",padx=7,pady=(0,5))
        self.charts[key]=c;self.series[key]=deque(maxlen=36)
    def tile(self,parent,key,title,accent=CYAN):
        f=self.panel(parent);col=len(parent.grid_slaves());parent.columnconfigure(col,weight=1,uniform="metric");f.grid(row=0,column=col,sticky="nsew",padx=2)
        self.label(f,title,DIM,TERM,("Cascadia Mono",9)).pack(anchor="w",padx=8,pady=(7,0))
        l=self.label(f,"—",accent,TERM,("Cascadia Mono",19,"bold"))
        l.pack(anchor="w",padx=8)
        self.metrics[key]=l;self.graph(f,key,15)
    def metric(self,key,text,number=None):
        self.metrics[key].configure(text=text)
        if number is None:return
        self.series[key].append(max(0,min(100,float(number))))
        canvas=self.charts[key]
        canvas.delete("all")
        w=max(10,canvas.winfo_width());h=max(12,canvas.winfo_height())
        step=max(4,w/36)
        for i,val in enumerate(self.series[key]):
            y=max(1,h-int(val*h/100))
            canvas.create_rectangle(int(i*step),y,int((i+1)*step)-1,h,outline="",fill=CYAN if key not in ("review",) else AMBER)
    def build(self):
        header=tk.Frame(self,bg=SIDE,highlightbackground=LINE,highlightthickness=1)
        header.pack(side="top",fill="x",padx=7,pady=(7,3))
        self.label(header,"AYAMIL DEFENSE  /  WEBSITE POSTURE",CYAN,SIDE,("Cascadia Mono",13,"bold")).pack(side="left",padx=12,pady=9)
        self.label(header,"V7  •  LOCAL CONSOLE   |   READ-ONLY",DIM,SIDE,("Cascadia Mono",10)).pack(side="right",padx=11)
        body=tk.PanedWindow(self,orient="horizontal",bg=LINE,sashwidth=5,bd=0,showhandle=False)
        body.pack(fill="both",expand=True,padx=7,pady=3)
        sidebar=tk.Frame(body,bg=SIDE,width=252)
        body.add(sidebar,minsize=190,stretch="never",width=252)
        work=tk.Frame(body,bg=BG);body.add(work,minsize=630,stretch="always")
        self.label(sidebar,"SYSTEM MONITOR",CYAN,SIDE,("Cascadia Mono",11,"bold")).pack(anchor="w",padx=8,pady=(10,8))
        for k,title in (("cpu","CPU"),("ram","SYSTEM RAM")):
            frame=self.panel(sidebar,"#5C6873")
            frame.pack(fill="x",padx=7,pady=3)
            self.label(frame,title,DIM,TERM,("Cascadia Mono",10)).pack(anchor="w",padx=8,pady=(8,0))
            self.metrics[k]=self.label(frame,"N/A",CYAN,TERM,("Cascadia Mono",20,"bold"))
            self.metrics[k].pack(anchor="w",padx=8)
            self.graph(frame,k,30)
        self.label(sidebar,"SCOPE CONTROL",CYAN,SIDE,("Cascadia Mono",11,"bold")).pack(anchor="w",padx=8,pady=(12,6))
        for text in ("HTTPS / PUBLIC DOCUMENTS","OWNER AUTHORIZATION","NO ACTIVE EXPLOIT CHECKS","REDACTED EVIDENCE ONLY"):
            self.label(sidebar,"●  "+text,GREEN,SIDE,("Cascadia Mono",9)).pack(anchor="w",padx=8,pady=3)
        side_log,self.system=self.textpane(sidebar,"SYSTEM LOG","●",GREEN)
        side_log.pack(fill="both",expand=True,padx=7,pady=(14,7))
        self.log(self.system,"[READY] Offline synthetic fixture.","green")
        self.log(self.system,"[SCOPE] No network request before explicit authorized URL.","dim")
        self.log(self.system,"[EXPORT] Local files only.","dim")
        metrics=tk.Frame(work,bg=BG);metrics.pack(fill="x",padx=0,pady=(0,5))
        for key,title,c in (("documents","DOCUMENTS",CYAN),("checks","CHECKS",CYAN),("review","REVIEW FLAGS",AMBER),("observed","OBSERVED",GREEN),("coverage","UNVERIFIED",PINK)):
            self.tile(metrics,key,title,c)
            self.metric(key,"0",0)
        rows=tk.PanedWindow(work,orient="vertical",bg=LINE,sashwidth=5,bd=0)
        rows.pack(fill="both",expand=True)
        upper=tk.PanedWindow(rows,orient="horizontal",bg=LINE,sashwidth=5,bd=0)
        lower=tk.PanedWindow(rows,orient="horizontal",bg=LINE,sashwidth=5,bd=0)
        rows.add(upper,minsize=180,stretch="always",height=340);rows.add(lower,minsize=200,stretch="always")
        p,self.events=self.textpane(upper,"01 / SCAN EVENT CONSOLE","STREAM")
        upper.add(p,minsize=275,stretch="always");self.log(self.events,"[READY] Start a synthetic fixture or authorized HTTPS review.","cyan")
        p,self.results=self.textpane(upper,"02 / CHECKS & EVIDENCE","REDACTED")
        upper.add(p,minsize=300,stretch="always");self.log(self.results,"Awaiting review. Evidence states are Observed / Review / Not verified.","dim")
        command=self.panel(lower,PINK);lower.add(command,minsize=275,stretch="always")
        bar=tk.Frame(command,bg=PANEL);bar.pack(fill="x",padx=1,pady=1)
        self.label(bar,"03 / REVIEW COMMAND",PINK,PANEL,("Segoe UI",11,"bold")).pack(side="left",padx=9,pady=7)
        self.label(bar,"SCOPE LOCK",DIM,PANEL,("Cascadia Mono",9)).pack(side="right",padx=8)
        ctl=tk.Frame(command,bg=TERM);ctl.pack(fill="both",expand=True,padx=12,pady=9)
        self.label(ctl,"REVIEW MODE",DIM,TERM,("Cascadia Mono",9,"bold")).pack(anchor="w")
        for value,title in ((True,"Synthetic fixtures (offline)"),(False,"Owned / authorized HTTPS website")):
            tk.Radiobutton(ctl,text=title,variable=self.demo,value=value,command=self.toggle_mode,bg=TERM,
                          fg=FG,activebackground=TERM,activeforeground=CYAN,selectcolor=BG,font=LABEL,
                          anchor="w",highlightthickness=0).pack(fill="x",anchor="w",pady=3)
        self.label(ctl,"AUTHORIZED PUBLIC DOCUMENT URL",DIM,TERM,("Cascadia Mono",9)).pack(anchor="w",pady=(9,3))
        self.entry=tk.Entry(ctl,textvariable=self.target,bg=PANEL,fg=FG,insertbackground=FG,font=MONO,bd=0,
                            relief="flat",disabledbackground="#101820",disabledforeground="#667788")
        self.entry.pack(fill="x",ipady=8)
        self.auth=tk.Checkbutton(ctl,text="I own this site or have explicit permission to review it.",variable=self.permit,bg=TERM,fg=FG,
                                activebackground=TERM,activeforeground=CYAN,selectcolor=BG,font=LABEL,anchor="w",
                                highlightthickness=0)
        self.auth.pack(fill="x",pady=6)
        buttons=tk.Frame(ctl,bg=TERM);buttons.pack(fill="x",pady=(4,5))
        self.start_btn=self.button(buttons,"START REVIEW",self.start,CYAN);self.start_btn.pack(side="left",padx=(0,5))
        self.cancel_btn=self.button(buttons,"CANCEL",self.cancel,PINK);self.cancel_btn.pack(side="left")
        self.cancel_btn.configure(state="disabled")
        self.label(ctl,"Public HTML only. No hidden file discovery. No execution.",DIM,TERM,("Segoe UI",9),wraplength=390,justify="left").pack(anchor="w",pady=(7,0))
        p,self.report_box=self.textpane(lower,"04 / REMEDIATION & COVERAGE","LOCAL REPORT",GREEN)
        lower.add(p,minsize=300,stretch="always")
        self.log(self.report_box,"Review output is not a penetration test. Backend and access control remain unverified.","dim")
        exports=tk.Frame(p,bg=PANEL);exports.pack(fill="x",pady=(0,1),padx=1)
        self.json_btn=self.button(exports,"JSON",lambda:self.export("json"),CYAN);self.json_btn.pack(side="left",padx=3,pady=3)
        self.html_btn=self.button(exports,"HTML",lambda:self.export("html"),CYAN);self.html_btn.pack(side="left",padx=3,pady=3)
        self.button(exports,"COMPARE REPORTS",self.diff,FG).pack(side="right",padx=4,pady=3)
        self.json_btn.configure(state="disabled");self.html_btn.configure(state="disabled")
        footer=tk.Frame(self,bg=SIDE,highlightbackground=LINE,highlightthickness=1);footer.pack(side="bottom",before=body,fill="x",padx=7,pady=(3,7))
        tk.Label(footer,textvariable=self.status,fg=GREEN,bg=SIDE,font=("Cascadia Mono",10),anchor="w").pack(side="left",padx=9,pady=6)
        self.label(footer,"F11  FULLSCREEN    ESC  EXIT FULLSCREEN   |   NO CLOUD",DIM,SIDE,("Cascadia Mono",9)).pack(side="right",padx=8)
        self.toggle_mode()
        def layout():
            body.sash_place(0, min(320,max(190,int(body.winfo_width()*.183))), 0)
            upper.sash_place(0,upper.winfo_width()//2,0)
            lower.sash_place(0,lower.winfo_width()//2,0)
            rows.sash_place(0,0,int(rows.winfo_height()*.44))
        self.after(100,layout)
    def toggle_mode(self):
        enabled="disabled" if self.demo.get() or self.busy else "normal"
        self.entry.configure(state=enabled);self.auth.configure(state=enabled)
        if self.demo.get(): self.permit.set(False)
    def telemetry(self):
        try:
            cpu,ram=self.monitor.read()
            for key,value in (("cpu",cpu),("ram",ram)):
                self.metric(key,f"{value:.1f}%" if value is not None else "N/A",value)
        except (OSError,ValueError,RuntimeError,KeyError):
            self.metric("cpu","N/A");self.metric("ram","N/A")
        self.after(1000,self.telemetry)
    def start(self):
        if self.busy:return
        demo=self.demo.get();url=self.target.get();approved=self.permit.get()
        if not demo:
            if not approved:
                self.status.set("OWNER AUTHORIZATION REQUIRED");self.log(self.system,"[BLOCKED] Authorization checkbox required.","amber");return
            try: canonical(url)
            except ScopeError:
                self.status.set("URL OUTSIDE SUPPORTED SCOPE");self.log(self.system,"[BLOCKED] Use ordinary public HTTPS document URL.","amber");return
        self.busy=True;self.stop=threading.Event();self.report=None
        self.live_docs=0;self.live_checks=0
        self.start_btn.configure(state="disabled");self.cancel_btn.configure(state="normal")
        self.json_btn.configure(state="disabled");self.html_btn.configure(state="disabled");self.toggle_mode()
        for box in (self.events,self.results,self.report_box):self.clear(box)
        for key in ("documents","checks","review","observed","coverage"):self.metric(key,"0",0)
        self.status.set("REVIEW IN PROGRESS")
        self.log(self.system,"[START] "+("Synthetic fixture / no network" if demo else "Authorized public review"),"cyan")
        def worker():
            try:
                r=run_review(url,authorized=approved,demo=demo,stop=self.stop,progress=lambda msg:self.queue.put(("progress",msg)))
                self.queue.put(("complete",r))
            except Exception:
                self.queue.put(("error","Review could not finish within scope."))
        threading.Thread(target=worker,daemon=True).start()
    def cancel(self):
        if self.busy:
            self.stop.set();self.status.set("CANCELLATION REQUESTED");self.log(self.system,"[CANCEL] Waiting for bounded I/O.","amber")
    def close(self):
        self.stop.set();self.destroy()
    def done(self):
        self.busy=False;self.start_btn.configure(state="normal");self.cancel_btn.configure(state="disabled");self.toggle_mode()
    def poll(self):
        while True:
            try: kind,value=self.queue.get_nowait()
            except queue.Empty:break
            if kind=="progress":
                self.log(self.events,"[STEP] "+value,"cyan")
                import re
                match=re.search(r"Document \d+: (\d+) checks recorded",value)
                if match:
                    self.live_docs+=1;self.live_checks+=int(match.group(1))
                    self.metric("documents",str(self.live_docs),100*self.live_docs/3)
                    self.metric("checks",str(self.live_checks),min(100,self.live_checks))
            if kind=="error":
                self.status.set("REVIEW FAILED / NO REPORT");self.log(self.system,value,"pink");self.done()
            if kind=="complete":
                self.report=value;self.show_report(value);self.done()
        self.after(100,self.poll)
    def show_report(self,r):
        total=len(r["findings"]);counts=r["summary"]
        for k,n in (("documents",len(r["documents"])),("checks",total),("review",counts.get("Review",0)),("observed",counts.get("Observed",0)),("coverage",counts.get("Not verified",0))):
            self.metric(k,str(n),min(100,n*100/max(1,total)) if k!="documents" else min(100,n*100/3))
        self.clear(self.results);self.clear(self.report_box)
        self.log(self.results,f"{r['mode'].upper()} / {r['status'].upper()}","cyan")
        for f in r["findings"]:
            tag={"Review":"amber","Observed":"green","Not verified":"pink"}.get(f["state"],"dim")
            self.log(self.results,f"{f['state'].upper():12}  {f['page']}  |  {f['check']}",tag)
            self.log(self.results,"  "+f["evidence"]+"  ["+f["confidence"]+"]","dim")
        self.results.yview_moveto(0)
        self.log(self.report_box,r["exposure_statement"],"amber")
        self.log(self.report_box,"REMEDIATION PRIORITIES","cyan")
        for f in r["findings"]:
            if f["state"]=="Review":
                self.log(self.report_box,f"{f['check']} / {f['confidence']} confidence","amber")
                self.log(self.report_box,"  "+f["recommendation"],"fg")
        self.log(self.report_box,"NOT VERIFIED / COVERAGE LIMITS","pink")
        for line in r["limitations"]:self.log(self.report_box,"• "+line,"dim")
        self.report_box.yview_moveto(0)
        self.log(self.events,f"[END] {total} check records; {r['status'].upper()}.","green")
        self.log(self.system,"[DONE] "+r["status"].upper()+" / export ready.","green")
        self.status.set(r["status"].upper()+" / LOCAL REDACTED REPORT")
        self.json_btn.configure(state="normal");self.html_btn.configure(state="normal")
    def export(self,kind):
        if not self.report:return
        path=filedialog.asksaveasfilename(parent=self,defaultextension="."+kind,filetypes=[(kind.upper(),"*."+kind)])
        if not path:return
        try:
            text=report_json(self.report) if kind=="json" else report_html(self.report)
            Path(path).write_text(text,encoding="utf-8")
            self.log(self.system,"[EXPORT] Local "+kind.upper()+" completed.","green")
        except OSError: messagebox.showerror("Export","Could not save the report.",parent=self)
    def diff(self):
        files=filedialog.askopenfilenames(parent=self,title="Select previous and current JSON reports",filetypes=[("JSON","*.json")])
        if len(files)!=2:return
        try:
            if any(Path(f).stat().st_size>2*1024*1024 for f in files):raise ValueError()
            result=compare(*(json.loads(Path(f).read_text(encoding="utf-8")) for f in files))
            self.clear(self.report_box)
            self.log(self.report_box,result["note"],"dim")
            for row in result["changed"]:
                self.log(self.report_box,f"{row['check']} | {row['state']}: {row['before']} → {row['after']}","amber")
            if not result["changed"]:self.log(self.report_box,"No aggregate check-state changes.","green")
        except (OSError,ValueError,KeyError,TypeError):
            messagebox.showerror("Compare","Select two complete compatible reports.",parent=self)

def main():
    import sys
    if sys.platform=="win32":
        try:
            import ctypes
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:pass
    Console().mainloop()

if __name__=="__main__":main()

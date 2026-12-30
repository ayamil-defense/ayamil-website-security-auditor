"""Aggregate local hardware telemetry only; no process enumeration."""
import sys
class Monitor:
    def __init__(self):
        self.previous=None
        try:
            import psutil
            self.psutil=psutil
        except ImportError:self.psutil=None
    def read(self):
        if self.psutil:
            return self.psutil.cpu_percent(interval=None),self.psutil.virtual_memory().percent
        if sys.platform=="win32":
            import ctypes as c
            from ctypes import wintypes as w
            class Memory(c.Structure):
                _fields_=[("size",w.DWORD),("load",w.DWORD)]+[(k,c.c_ulonglong) for k in ("total","avail","page_total","page_avail","virt_total","virt_avail","extra")]
            m=Memory();m.size=c.sizeof(m)
            kernel=c.windll.kernel32
            ram=float(m.load) if kernel.GlobalMemoryStatusEx(c.byref(m)) else None
            i,k,u=w.FILETIME(),w.FILETIME(),w.FILETIME()
            def t(ft):return ft.dwHighDateTime<<32|ft.dwLowDateTime
            if kernel.GetSystemTimes(c.byref(i),c.byref(k),c.byref(u)):
                idle,total=t(i),t(k)+t(u)
                cpu=self.delta(idle,total)
                return cpu,ram
            return None,ram
        if sys.platform.startswith("linux"):
            from pathlib import Path
            fields=Path("/proc/stat").read_text().splitlines()[0].split()[1:9]
            values=[int(x) for x in fields]
            idle=values[3]+values[4]
            cpu=self.delta(idle,sum(values))
            mem={s.split(":")[0]:int(s.split()[1]) for s in Path("/proc/meminfo").read_text().splitlines() if s.startswith(("MemTotal:","MemAvailable:"))}
            ram=100*(mem["MemTotal"]-mem["MemAvailable"])/mem["MemTotal"]
            return cpu,ram
        return None,None
    def delta(self,idle,total):
        prior=self.previous;self.previous=(idle,total)
        if prior and total>prior[1]:
            return max(0.,min(100.,100*(1-(idle-prior[0])/(total-prior[1]))))
        return None

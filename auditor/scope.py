"""Conservative HTTPS reader. No discovery, payloads, credentials, or browser execution."""
from __future__ import annotations
import hashlib
import http.client
import ipaddress
import queue
import re
import socket
import ssl
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from urllib.parse import urlsplit, urlunsplit, urljoin

MAX_BYTES = 512 * 1024
MAX_PAGES = 3
MAX_REQUESTS = 5
MAX_SECONDS = 25
MAX_REDIRECTS = 2
RISKY = re.compile(r"(?:^|[-_/\.])(admin|api|auth|login|logout|signin|signout|register|signup|account|delete|remove|reset|download|upload|export|checkout|cart|payment|manage|action|edit|settings|private|secret|token|debug|internal|callback|oauth|webhook|wp-admin|cgi-bin)(?:$|[-_/\.])", re.I)

class ScopeError(ValueError):
    pass

class Cancelled(Exception):
    pass

def canonical(raw: str) -> str:
    if len(raw) > 2048 or not raw or any(ord(c) < 33 or ord(c) > 126 for c in raw):
        raise ScopeError("Use a well-formed public HTTPS URL without spaces.")
    try:
        u = urlsplit(raw)
        port = u.port
    except ValueError:
        raise ScopeError("Invalid URL.") from None
    if u.scheme.lower() != "https" or u.username is not None or u.password is not None or port not in (None, 443) or u.query or u.fragment:
        raise ScopeError("Only HTTPS port 443 URLs without credentials, query, or fragment are accepted.")
    host = u.hostname or ""
    if not re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?", host) or "." not in host or any(not x or len(x)>63 or x[0]=="-" or x[-1]=="-" for x in host.split(".")):
        raise ScopeError("Use a public DNS hostname.")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise ScopeError("IP-literal targets are not accepted.")
    if host.endswith((".local", ".localhost", ".internal", ".test", ".onion", ".invalid")):
        raise ScopeError("Private or reserved hostnames are not accepted.")
    path = u.path or "/"
    if (not re.fullmatch(r"/[A-Za-z0-9/_~.\-]*", path) or
        "//" in path or any(x in (".","..") or x.startswith(".") for x in path.split("/") if x) or RISKY.search(path)):
        raise ScopeError("Only ordinary public document paths are supported.")
    if "." in path.rsplit("/",1)[-1] and not path.lower().endswith((".html",".htm")):
        raise ScopeError("Only public HTML document paths are supported.")
    return urlunsplit(("https", host, path, "", ""))

def origin(url: str) -> str:
    return "https://" + str(urlsplit(url).hostname)

def observed_link(base: str, href: str) -> str | None:
    if not href or href.startswith(("#", "?")):
        return None
    try:
        candidate = canonical(urljoin(base, href))
        return candidate if origin(base) == origin(candidate) else None
    except (ValueError, UnicodeError):
        return None

def public_ips(host: str, resolver=socket.getaddrinfo) -> list[str]:
    out = []
    for family, _, _, _, sockaddr in resolver(host, 443, type=socket.SOCK_STREAM):
        if family not in (socket.AF_INET, socket.AF_INET6):
            raise ScopeError("Unsupported DNS answer.")
        ip = ipaddress.ip_address(sockaddr[0])
        if not ip.is_global or ip.is_multicast or ip.is_reserved or ip.is_loopback or ip.is_link_local or getattr(ip, "ipv4_mapped", None):
            raise ScopeError("Scope blocked because DNS includes a non-public address.")
        if str(ip) not in out:
            out.append(str(ip))
    if not out:
        raise ScopeError("No public addresses resolved.")
    return out

@dataclass
class Page:
    url: str
    status: int
    headers: list[tuple[str,str]]
    body: bytes
    tls_version: str = ""
    certificate_days: int | None = None
    complete: bool = True
    timestamp: str = ""
    simulated: bool = False
    redirects: int = 0

    def values(self, name: str) -> list[str]:
        return [v for k,v in self.headers if k.lower()==name.lower()]

    @property
    def digest(self) -> str:
        return hashlib.sha256(self.body).hexdigest()

def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")

class PinnedHTTPS(http.client.HTTPSConnection):
    def __init__(self, host: str, addr: str, timeout: float):
        super().__init__(host, 443, timeout=timeout, context=ssl.create_default_context())
        self.addr = addr
    def connect(self):
        raw = socket.create_connection((self.addr,443), timeout=self.timeout)
        try:
            self.sock = self._context.wrap_socket(raw, server_hostname=self.host)
        except BaseException:
            raw.close()
            raise

class Reader:
    def __init__(self, stop=None):
        self.stop = stop or threading.Event()
        self.deadline = time.monotonic() + MAX_SECONDS
        self.requests = 0
        self.last = 0.
        self.total_bytes = 0
        self.ips: dict[str,list[str]] = {}
        self.lock = threading.Lock()
        self.active: PinnedHTTPS | None = None

    def check(self):
        if self.stop.is_set():
            raise Cancelled()
        if time.monotonic() >= self.deadline:
            raise ScopeError("Review time limit reached.")

    def resolve(self, host: str) -> list[str]:
        if host not in self.ips:
            q: queue.Queue = queue.Queue()
            def work():
                try: q.put((True, public_ips(host)))
                except Exception: q.put((False, []))
            threading.Thread(target=work, daemon=True).start()
            while True:
                self.check()
                try:
                    ok, addresses = q.get(timeout=.1)
                    if not ok:
                        raise ScopeError("Public DNS validation did not succeed.")
                    self.ips[host] = addresses
                    break
                except queue.Empty:
                    continue
        return self.ips[host]

    def abort(self):
        self.stop.set()
        with self.lock:
            conn = self.active
        if conn and conn.sock:
            try:
                conn.sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    def read(self, url: str, expected: str) -> Page:
        for hop in range(MAX_REDIRECTS+1):
            self.check()
            url = canonical(url)
            if origin(url) != expected:
                raise ScopeError("Cross-origin navigation blocked.")
            if self.requests >= MAX_REQUESTS:
                raise ScopeError("Request budget reached.")
            wait = .85-(time.monotonic()-self.last)
            if wait > 0 and self.stop.wait(wait):
                raise Cancelled()
            self.check()
            u=urlsplit(url)
            ips=self.resolve(u.hostname)
            self.requests += 1
            self.last = time.monotonic()
            conn=PinnedHTTPS(u.hostname, ips[0], min(4.,max(.1,self.deadline-time.monotonic())))
            with self.lock:
                self.active=conn
            done=threading.Event()
            def watchdog():
                while not done.wait(.1):
                    if self.stop.is_set() or time.monotonic()>=self.deadline:
                        if conn.sock:
                            try: conn.sock.shutdown(socket.SHUT_RDWR)
                            except OSError: pass
                        return
            threading.Thread(target=watchdog,daemon=True).start()
            try:
                conn.connect()
                tls=conn.sock.version() or ""
                certificate=conn.sock.getpeercert()
                days=None
                if certificate.get("notAfter"):
                    days=int((ssl.cert_time_to_seconds(certificate["notAfter"])-time.time())//86400)
                conn.request("GET",u.path or "/",headers={"User-Agent":"Ayamil-Website-Posture/1.0 (owner-authorized review)","Accept":"text/html, application/xhtml+xml","Accept-Encoding":"identity","Connection":"close"})
                response=conn.getresponse()
                headers=response.getheaders()
                if sum(len(k)+len(v) for k,v in headers)>65536:
                    raise ScopeError("Response header budget reached.")
                if response.status in (301,302,303,307,308):
                    locations=[v for k,v in headers if k.lower()=="location"]
                    next_url=observed_link(url, locations[0]) if len(locations)==1 else None
                    if not next_url or hop==MAX_REDIRECTS:
                        raise ScopeError("Redirect outside supported scope or redirect limit.")
                    url=next_url
                    continue
                if response.status >= 400:
                    # Do not ingest authentication/error diagnostics or private response content.
                    return Page(url,response.status,[],b"",tls,days,False,now(),redirects=hop)
                mime=response.getheader("Content-Type","").split(";",1)[0].strip().lower()
                enc=response.getheader("Content-Encoding","identity").strip().lower()
                if mime not in ("text/html","application/xhtml+xml") or enc not in ("","identity"):
                    raise ScopeError("Non-HTML or encoded document omitted.")
                data=bytearray()
                cap=min(MAX_BYTES,MAX_BYTES*MAX_PAGES-self.total_bytes)
                while len(data)<=cap:
                    self.check()
                    part=response.read1(min(8192,cap+1-len(data)))
                    if not part: break
                    data.extend(part)
                declared=response.getheader("Content-Length")
                complete=len(data)<=cap and (not declared or (declared.isdigit() and int(declared)==len(data)))
                body=bytes(data[:cap])
                self.total_bytes+=len(body)
                return Page(url,response.status,headers,body,tls,days,complete,now(),redirects=hop)
            except (OSError,ssl.SSLError,http.client.HTTPException):
                self.check()
                raise ScopeError("HTTPS connection or response validation failed.") from None
            finally:
                done.set()
                conn.close()
                with self.lock:
                    self.active=None
        raise ScopeError("Redirect limit reached.")

"""Pure evidence analysis; never outputs document text, header values, cookies or routes."""
from __future__ import annotations
from collections import Counter
from dataclasses import asdict, dataclass
from html import escape
from html.parser import HTMLParser
import json
import re
import threading
from urllib.parse import urljoin, urlsplit
from .scope import Page, Reader, ScopeError, Cancelled, canonical, origin, observed_link, now, MAX_PAGES, MAX_BYTES

LIMITS = (
    "Backend source, database, authentication enforcement and authorization logic are not verified.",
    "No hidden routes, directory or port enumeration, exploit attempts, credential searches or form submissions.",
    "No browser execution, third-party requests, source-map downloads, external script retrieval or active CORS probes.",
    "Only sampled public HTML responses were inspected. No exposure observed is not a guarantee of security.",
    "Markup checks use a limited static parser, not browser-equivalent HTML validation or execution.",
    "Configuration indicators have context-dependent false positives. Confirm applicability with the website maintainer.",
)
@dataclass(frozen=True)
class Finding:
    page: str
    check: str
    state: str
    confidence: str
    evidence: str
    recommendation: str

def decode_markup(page: Page) -> str:
    """Decode bounded HTML without silently replacing undecodable bytes.

    Unknown, conflicting or malformed declarations are coverage failures, not
    evidence that markup indicators are absent. Never expose a charset value.
    """
    aliases={
        "utf-8":"utf-8-sig", "utf8":"utf-8-sig",
        "us-ascii":"ascii", "ascii":"ascii",
        "windows-1252":"cp1252", "cp1252":"cp1252",
        "iso-8859-1":"cp1252", "latin1":"cp1252",
    }
    encodings=set()
    for value in page.values("Content-Type"):
        # HTTP parameter labels are case insensitive. Don't infer arbitrary codecs.
        for part in value.split(";")[1:]:
            key, sep, raw=part.strip().partition("=")
            if key.strip().lower()!="charset":
                continue
            token=raw.strip()
            if token.startswith(('"',"'")):
                if len(token)<2 or token[-1]!=token[0]:
                    raise ValueError("Unsupported markup encoding.")
                token=token[1:-1]
            codec=aliases.get(token.lower()) if sep else None
            if codec is None:
                raise ValueError("Unsupported markup encoding.")
            encodings.add(codec)
    if len(encodings)>1:
        raise ValueError("Conflicting markup encodings.")
    encoding=next(iter(encodings),"utf-8-sig")
    if page.body.startswith(b"\xef\xbb\xbf") and encoding!="utf-8-sig":
        raise ValueError("Conflicting markup encoding and byte-order marker.")
    decoded=page.body.decode(encoding,errors="strict")
    if "\x00" in decoded:
        raise ValueError("Unsupported markup code units.")
    return decoded

class Markup(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links=[]
        self.http=0
        self.scripts=0
        self.external_scripts=0
        self.external_no_sri=0
        self.external_forms=0
        self.insecure_forms=0
        self.forms=0
        self.iframes=0
        self.unsandboxed=0
        self.inline_script=False
        self.inline_count=0
        self.map_ref=False
        self.message_ref=False
        self.worker_ref=False
        self.config_ref=False
        self.meta_csp=False
        self.inline_handler=0
        self.base=""
        self.buffer=""
    def parse(self, text: str, base: str):
        self.base=base
        self.feed(text)
        self.close()
        if self.inline_script or self.cdata_elem is not None or self.rawdata:
            raise ValueError("Incomplete markup parser input.")
        return self
    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        self.handle_endtag(tag)
    def handle_starttag(self, tag, attrs):
        a={k.lower():(v or "") for k,v in attrs}
        if tag=="a" and a.get("href"): self.links.append(a["href"])
        if tag in ("img","audio","video","source","track","iframe","script","link","object","embed"):
            attr=a.get("src") or a.get("href") or a.get("data") or ""
            if attr.startswith("http://"): self.http+=1
            if "srcset" in a and any(x.strip().startswith("http://") for x in a["srcset"].split(",")): self.http+=1
        if tag=="script":
            self.scripts+=1
            src=a.get("src")
            if src:
                target=urlsplit(urljoin(self.base,src))
                if target.scheme in ("https","http") and target.netloc!=urlsplit(self.base).netloc:
                    self.external_scripts+=1
                    if not a.get("integrity"): self.external_no_sri+=1
            else:
                self.inline_script=True
                self.inline_count+=1
        if tag=="form":
            self.forms+=1
            action=urlsplit(urljoin(self.base,a.get("action") or self.base))
            self.insecure_forms+=int(action.scheme=="http")
            self.external_forms+=int(bool(action.netloc) and action.netloc!=urlsplit(self.base).netloc)
        if tag=="iframe":
            self.iframes+=1
            self.unsandboxed+=int("sandbox" not in a)
        if tag=="meta" and a.get("http-equiv","").lower()=="content-security-policy": self.meta_csp=True
        self.inline_handler+=sum(k.startswith("on") for k in a)
    def handle_data(self,data):
        if self.inline_script:
            # Metadata only: no credential/token values, no snippets, no source-map targets.
            self.map_ref|="sourceMappingURL" in data
            self.message_ref|=("postMessage" in data or re.search(r"addEventListener\(\s*['\"]message",data) is not None)
            self.worker_ref|=("serviceWorker" in data)
            self.config_ref|=bool(re.search(r"\b(?:window\.|globalThis\.)\s*(?:__?CONFIG__?|__?ENV__?|__?INITIAL_STATE__?)\b",data,re.I))
    def handle_endtag(self,tag):
        if tag=="script": self.inline_script=False

def csp_directives(policy: str) -> dict[str,list[str]]:
    d={}
    for part in policy.split(";"):
        tokens=part.lower().split()
        if tokens: d.setdefault(tokens[0],tokens[1:])
    return d

def audit(page: Page, pid: str) -> tuple[list[Finding],list[str]]:
    rows=[]
    def add(check, state, evidence, action, confidence="High"):
        rows.append(Finding(pid,check,state,confidence,evidence,action))
    def exists(name):
        return any(x.strip() for x in page.values(name))
    if page.status != 200 or not page.complete:
        add("Response coverage","Not verified","Response omitted, alternate status, or size limit.","Review a complete public HTML document. No negative finding is inferred.")
        return rows,[]
    mark=Markup()
    try:
        mark.parse(decode_markup(page),page.url)
    except (ValueError,UnicodeError):
        add("Markup coverage","Not verified","Markup could not be completely decoded or interpreted; header evidence is retained.","Review the document encoding and markup locally.")
        mark=None
    add("Redirect handling","Observed",f"{page.redirects} same-origin redirect(s) followed; other origins not visited.","Verify intended canonical navigation and redirect policy.")
    if page.tls_version:
        add("TLS","Observed" if page.tls_version in ("TLSv1.2","TLSv1.3") else "Review","Verified HTTPS connection; protocol "+page.tls_version if page.tls_version in ("TLSv1.2","TLSv1.3") else "Connection metadata needs review.","Keep certificate chain valid and use current TLS settings.")
    else: add("TLS","Not verified","No handshake metadata.","Review live certificate and TLS settings separately.")
    if page.certificate_days is not None:
        add("Certificate lifetime","Review" if page.certificate_days<30 else "Observed",f"{page.certificate_days} days until reported expiry.","Schedule certificate renewal and monitor expiry.")
    policies=[csp_directives(x) for x in page.values("Content-Security-Policy")]
    if not policies:
        add("CSP enforcement","Review","No enforcing CSP response header; report-only or meta may exist.","Assess an enforcing CSP appropriate to the application.","High")
    else:
        broad=any(any(x in ("*","'unsafe-inline'","'unsafe-eval'","http:","https:") for x in p.get("script-src",p.get("default-src",[]))) for p in policies)
        explicit=all("script-src" in p or "default-src" in p for p in policies)
        add("CSP script policy","Review" if broad or not explicit else "Observed","Broad or incomplete script policy indicators." if broad or not explicit else "Script/default scope declared in observed policy.","Review actual effective CSP and nonce/hash strategy; multiple policies intersect.","Medium")
        add("CSP framing","Observed" if any("frame-ancestors" in p for p in policies) else "Review","Frame-ancestors directive "+("seen." if any("frame-ancestors" in p for p in policies) else "not seen."),"Define framing policy according to expected embeds.","High")
        for directive in ("object-src","base-uri","form-action"):
            present=any(directive in p for p in policies)
            add("CSP "+directive,"Observed" if present else "Review",directive+(" explicitly declared." if present else " not explicitly declared."),"Review policy in application context.","Medium")
    pragma=" ".join(page.values("Strict-Transport-Security")).lower()
    m=re.search(r"\bmax-age\s*=\s*(\d{1,12})",pragma)
    add("HSTS","Observed" if m and int(m.group(1))>0 else "Review","Positive HSTS duration declared." if m and int(m.group(1))>0 else "Enforcing HSTS duration not observed.","Enable appropriate HSTS after verifying all affected HTTPS deployments.")
    for header, check, requirement, action in [
        ("X-Content-Type-Options","MIME sniffing","nosniff","Set nosniff where appropriate and serve correct media types."),
        ("Referrer-Policy","Referrer privacy",None,"Set an explicit referrer policy appropriate to privacy requirements."),
        ("Permissions-Policy","Feature permissions",None,"Restrict unnecessary browser capabilities."),
        ("Cross-Origin-Opener-Policy","Opener isolation",None,"Assess opener isolation against application functionality."),
        ("Cross-Origin-Embedder-Policy","Embedder isolation",None,"Assess embedder controls against resources and functionality."),
        ("Cross-Origin-Resource-Policy","Resource policy",None,"Assess cross-origin resource policy for this response."),
    ]:
        good=any(v.strip().lower()==requirement for v in page.values(header)) if requirement else exists(header)
        add(check,"Observed" if good else "Review","Expected declaration observed." if good else "Expected declaration not observed.",""+action,"High" if requirement else "Medium")
    frame=exists("X-Frame-Options") or any("frame-ancestors" in p for p in policies)
    add("Framing controls","Observed" if frame else "Review","Framing declaration observed." if frame else "No explicit framing declaration found.","Define allowed framing and review legitimate embedding.","Medium")
    cookies=page.values("Set-Cookie")
    if cookies:
        counters=Counter()
        for cookie in cookies:
            attrs={s.split("=",1)[0].strip().lower():s.split("=",1)[-1].strip().lower() for s in cookie.split(";")[1:]}
            for a in ("secure","httponly","samesite"):
                counters[a]+=int(a not in attrs)
            counters["same_none_insecure"]+=int(attrs.get("samesite")=="none" and "secure" not in attrs)
        review=any(counters.values())
        add("Cookie attributes","Review" if review else "Observed",f"{len(cookies)} declaration(s); missing Secure {counters['secure']}, HttpOnly {counters['httponly']}, SameSite {counters['samesite']}; SameSite=None without Secure {counters['same_none_insecure']}. Values and names omitted.","Review attributes for each cookie's purpose; not all cookies need HttpOnly.","Medium")
    else:
        add("Cookie attributes","Not verified","No Set-Cookie declaration on sampled response.","Review authenticated/session responses separately.")
    acao=page.values("Access-Control-Allow-Origin")
    credentials=any(x.strip().lower()=="true" for x in page.values("Access-Control-Allow-Credentials"))
    if acao:
        wildcard=any(x.strip()=="*" for x in acao)
        add("Observed CORS","Review" if wildcard or credentials else "Observed","Wildcard or credential declaration observed." if wildcard or credentials else "Origin-specific CORS declaration observed; value omitted.","Confirm CORS on intended routes; no alternate Origin request was made.","Medium")
    else:
        add("Observed CORS","Not verified","No CORS declaration in this request.","Confirm allowed origins in server configuration.")
    cc=",".join(page.values("Cache-Control")).lower()
    add("Response cache policy","Observed" if cc else "Review","Cache-Control present." if cc else "No explicit cache policy observed.","Verify sensitive responses use suitable private/no-store policies; this public page may be cacheable.","Medium")
    if exists("Server") or exists("X-Powered-By"):
        add("Public technology metadata","Review","Server/ framework indicator header observed; exact value suppressed.","Review whether public version disclosures are necessary.","Medium")
    else: add("Public technology metadata","Observed","No selected technology indicator headers.","Retain minimal public metadata.")
    if mark is None:
        for label in ("Mixed content references","Form destinations","Third-party script integrity",
                      "Iframe restrictions","Public source-map indicators","Service worker indicators",
                      "Cross-window messaging","Client configuration indicators"):
            if label=="Public source-map indicators" and (exists("SourceMap") or exists("X-SourceMap")):
                add(label,"Review","Source-map header indicator observed; markup not verified; location omitted.","Review whether publication is intended.","Medium")
            else:
                add(label,"Not verified","Markup interpretation incomplete; indicator presence or absence is unknown.","Review the complete document locally.","High")
        return rows,[]
    add("Mixed content references","Review" if mark.http else "Observed",f"{mark.http} insecure resource reference indicator(s).","Use HTTPS resources; verify actual browser behavior.","Medium")
    add("Form destinations","Review" if mark.external_forms or mark.insecure_forms else "Observed",f"{mark.forms} form(s); {mark.external_forms} cross-origin, {mark.insecure_forms} insecure destination indicators. No submissions.","Confirm destinations are intentional and HTTPS.","Medium")
    add("Third-party script integrity","Review" if mark.external_no_sri else "Observed",f"{mark.external_scripts} remote script references; {mark.external_no_sri} without integrity attribute.","Review dependency trust and integrity where the asset is immutable.","Medium")
    add("Iframe restrictions","Review" if mark.unsandboxed else "Observed",f"{mark.iframes} iframe(s); {mark.unsandboxed} without sandbox attribute.","Review each embed's required permissions.","Medium")
    add("Public source-map indicators","Review" if mark.map_ref or exists("SourceMap") or exists("X-SourceMap") else "Observed","Source-map reference indicator present; location not accessed or disclosed." if mark.map_ref or exists("SourceMap") or exists("X-SourceMap") else "No source-map reference observed in sampled HTML/headers.","Review whether production source-map publication is intended.","Medium")
    add("Service worker indicators","Review" if mark.worker_ref else "Observed","Inline service-worker reference observed." if mark.worker_ref else "No inline service-worker reference observed.","Confirm cache scope and service-worker update policy.","Low")
    add("Cross-window messaging","Review" if mark.message_ref else "Observed","Inline messaging API indicator observed, without code or origin disclosure." if mark.message_ref else "No inline messaging API indicator observed.","Review message origin validation in the owned source; no runtime behavior tested.","Low")
    add("Client configuration indicators","Review" if mark.config_ref else "Observed","Public inline configuration/state marker present; all values omitted." if mark.config_ref else "No selected inline configuration marker observed.","Review what data is intentionally exposed to the browser. Public client code is expected; do not include sensitive server-side state.","Low")
    return rows,mark.links

def sample() -> list[Page]:
    base="https://fixture.example"
    headers=[("Content-Type","text/html"),("Strict-Transport-Security","max-age=31536000"),("Content-Security-Policy","default-src 'self'; script-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'self'"),("X-Content-Type-Options","nosniff"),("Referrer-Policy","strict-origin-when-cross-origin"),("Set-Cookie","demo=synthetic; Secure; SameSite=Lax"),("Cache-Control","public, max-age=60")]
    a=("<html><head><script src='https://cdn.example/demo.js'></script></head><body>"
       "<img src='http://fixture.example/banner.png'><a href='/about'>About</a>"
       "<form action='https://fixture.example/contact'></form><iframe src='/preview'></iframe>"
       "<script>window.__CONFIG__ = {}; navigator.serviceWorker; window.postMessage;</script></body></html>").encode()
    b=b"<html><body><h1>Fixture about</h1><a href='/'>Home</a></body></html>"
    return [Page(base+"/",200,headers,a,"TLSv1.3",65,True,now(),True),
            Page(base+"/about",200,[x for x in headers if x[0]!='Content-Security-Policy'],b,"TLSv1.3",65,True,now(),True)]

def run_review(url: str="", *, authorized=False, demo=True, stop=None, progress=lambda msg:None, reader_factory=Reader) -> dict:
    stop=stop or threading.Event()
    timestamp=now()
    findings=[]
    pages=[]
    status="complete"
    def check():
        if stop.is_set(): raise Cancelled()
    try:
        if demo:
            target="https://fixture.example"
            samples=sample()
            reader=None
            todo=[p.url for p in samples]
        else:
            if not authorized: raise ScopeError("Owner authorization required.")
            start=canonical(url)
            target=origin(start)
            reader=reader_factory(stop)
            todo=[start]
            samples=[]
        seen=set()
        signatures=[]
        while todo and len(pages)<MAX_PAGES:
            check()
            candidate=todo.pop(0)
            if candidate in seen: continue
            seen.add(candidate)
            pid=f"Document {len(pages)+1:02}"
            progress(f"{pid}: reading {'synthetic fixture' if demo else 'authorized public document'}.")
            try:
                page=next(p for p in samples if p.url==candidate) if demo else reader.read(candidate,target)
            except ScopeError:
                pages.append({"id":pid,"status":"omitted","timestamp":now()})
                findings.append(Finding(pid,"Response coverage","Not verified","Document unavailable within review constraints.","Check accessibility and ownership scope.","High"))
                progress(f"{pid}: omitted within scope.")
                continue
            check()
            rows,links=audit(page,pid)
            findings.extend(rows)
            markup_complete=(page.complete and page.status==200 and not any(
                f.check=="Markup coverage" and f.state=="Not verified" for f in rows))
            pages.append({"id":pid,"http_status":page.status,"body_bytes":len(page.body),"sha256":page.digest if page.complete else None,"complete":page.complete,"markup_complete":markup_complete,"timestamp":page.timestamp})
            if page.complete and page.status==200:
                signatures.append(tuple(bool(page.values(x)) for x in ("Content-Security-Policy","Strict-Transport-Security","X-Content-Type-Options","Referrer-Policy")))
            progress(f"{pid}: {len(rows)} checks recorded; evidence redacted.")
            if not demo and len(pages)==1 and markup_complete:
                # Only ordinary hrefs explicitly observed in first public page; no discovery or probing.
                for href in links:
                    if len(todo)>=MAX_PAGES-1: break
                    link=observed_link(page.url,href)
                    if link and re.fullmatch(r"/(?:about|about-us|contact|contact-us|services|privacy|privacy-policy|terms|terms-of-service|help|faq|accessibility)(?:/|\.html?)?",urlsplit(link).path,re.I) and link not in seen and link not in todo and link!=page.url:
                        todo.append(link)
        if len(signatures)>1:
            diff=len(set(signatures))>1
            findings.append(Finding("Sample","Cross-page consistency","Review" if diff else "Observed","Selected header-presence patterns differ." if diff else "Selected header-presence patterns match.","Confirm response-specific policy differences are intentional.","Medium"))
        if any(p.get("status")=="omitted" or not p.get("complete") or p.get("http_status")!=200 or not p.get("markup_complete") for p in pages):
            status="partial"
    except Cancelled:
        status="cancelled";progress("Review cancelled. Partial evidence retained only.")
    if not pages and status=="complete": status="partial"
    summary=dict(Counter(x.state for x in findings))
    exposure="No exposure observed in the sampled checks; exposure-specific review may be incomplete." if not any(x.check in ("Public source-map indicators","Client configuration indicators") and x.state=="Review" for x in findings) and status=="complete" else "Review indicators or incomplete coverage exist; no conclusion about hidden code."
    return {"schema":1,"mode":"synthetic fixture" if demo else "authorized public HTTPS","origin":target,"started":timestamp,"finished":now(),"status":status,"documents":pages,"summary":summary,"exposure_statement":exposure,"findings":[asdict(x) for x in findings],"limitations":list(LIMITS)}

def report_json(report: dict) -> str:
    return json.dumps(report, ensure_ascii=False, indent=2)
def report_html(report: dict) -> str:
    def e(x):return escape(str(x),quote=True)
    rows="".join("<tr>"+"".join("<td>"+e(r[k])+"</td>" for k in ("page","check","state","confidence","evidence","recommendation"))+"</tr>" for r in report["findings"])
    docs="".join("<li>"+e(str(x))+"</li>" for x in report["documents"])
    limits="".join("<li>"+e(x)+"</li>" for x in report["limitations"])
    return ("<!doctype html><html lang='en'><meta charset='utf-8'><meta name='viewport' content='width=device-width'><title>Ayamil posture report</title><style>"
        "body{font:15px system-ui;background:#05090e;color:#e8f0f5;margin:32px}h1,h2{color:#27e8d5}table{border-collapse:collapse;width:100%}td,th{padding:9px;border:1px solid #485764;text-align:left;vertical-align:top}li{overflow-wrap:anywhere}"
        "</style><h1>Website posture review</h1><p>"+e(report["origin"])+" · "+e(report["mode"])+" · "+e(report["status"])+"</p><p>"+e(report["started"])+" to "+e(report["finished"])+"</p><p>"+e(report["exposure_statement"])+"</p><h2>Evidence</h2><table><thead><tr><th>Document</th><th>Check</th><th>State</th><th>Confidence</th><th>Evidence</th><th>Remediation</th></tr></thead><tbody>"+rows+"</tbody></table><h2>Document evidence hashes</h2><ul>"+docs+"</ul><h2>Coverage and limitations</h2><ul>"+limits+"</ul></html>")

# Imported report labels are untrusted. Only the fixed local review vocabulary is
# allowed in the comparison output; arbitrary evidence text stays in the input.
CHECK_LABELS = frozenset((
    "Response coverage", "Markup coverage", "Redirect handling", "TLS",
    "Certificate lifetime", "CSP enforcement", "CSP script policy",
    "CSP framing", "CSP object-src", "CSP base-uri", "CSP form-action",
    "HSTS", "MIME sniffing", "Referrer privacy", "Feature permissions",
    "Opener isolation", "Embedder isolation", "Resource policy",
    "Framing controls", "Cookie attributes", "Observed CORS",
    "Response cache policy", "Public technology metadata",
    "Mixed content references", "Form destinations", "Third-party script integrity",
    "Iframe restrictions", "Public source-map indicators", "Service worker indicators",
    "Cross-window messaging", "Client configuration indicators", "Cross-page consistency",
))
STATES = frozenset(("Observed", "Review", "Not verified"))

# Every completely interpreted document emits these fixed, non-conditional
# checks. The certificate row is optional when metadata is unavailable; CSP has
# exactly one of two mutually exclusive inventory shapes. This is schema 1's
# comparison contract, including previously exported reports without
# markup_complete. It is structural validation, not proof of authenticity.
CSP_POLICY_CHECKS = frozenset((
    "CSP script policy", "CSP framing", "CSP object-src", "CSP base-uri",
    "CSP form-action",
))
CSP_ABSENT_CHECKS = frozenset(("CSP enforcement",))
REQUIRED_DOCUMENT_CHECKS = CHECK_LABELS - (
    CSP_POLICY_CHECKS | CSP_ABSENT_CHECKS | frozenset((
        "Response coverage", "Markup coverage", "Cross-page consistency",
        "Certificate lifetime",
    ))
)


def _validate_comparison_identity(report: dict) -> tuple[str, str]:
    mode, target = report.get("mode"), report.get("origin")
    if mode not in ("synthetic fixture", "authorized public HTTPS") or not isinstance(target, str):
        raise ValueError("Unknown review identity.")
    if mode == "synthetic fixture":
        if target != "https://fixture.example":
            raise ValueError("Invalid synthetic identity.")
    else:
        # Pure lexical validation only; no DNS lookup, read or target action.
        if canonical(target) != target + "/" or origin(target) != target:
            raise ValueError("Invalid review origin.")
    return mode, target

def compare(old: dict,new: dict) -> dict:
    # Aggregate only; ordinal document IDs cannot imply route identity.
    def counts(r):
        if not isinstance(r,dict) or type(r.get("schema")) is not int or r["schema"]!=1:
            raise ValueError("Unsupported report schema.")
        if r.get("status")!="complete":
            raise ValueError("Compare only complete reports.")
        identity = _validate_comparison_identity(r)
        docs=r.get("documents")
        if not isinstance(docs,list) or not 1<=len(docs)<=MAX_PAGES:
            raise ValueError("Invalid document coverage.")
        if identity[0] == "synthetic fixture" and len(docs) != 2:
            raise ValueError("Invalid synthetic coverage.")
        ids=set()
        for i,d in enumerate(docs,1):
            expected=f"Document {i:02}"
            if (not isinstance(d,dict) or d.get("id")!=expected or
                d.get("complete") is not True or
                type(d.get("http_status")) is not int or d["http_status"]!=200 or
                d.get("markup_complete",True) is not True):
                raise ValueError("Incomplete or invalid document coverage.")
            size, digest = d.get("body_bytes"), d.get("sha256")
            if (type(size) is not int or not 0 <= size <= MAX_BYTES or
                not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest)):
                raise ValueError("Invalid document evidence metadata.")
            ids.add(expected)
        findings=r.get("findings")
        if not isinstance(findings,list) or not findings or len(findings)>MAX_PAGES*len(CHECK_LABELS)+1:
            raise ValueError("Invalid finding inventory.")
        result=Counter()
        seen=set()
        inventory={pid: set() for pid in ids}
        for row in findings:
            if not isinstance(row,dict):
                raise ValueError("Invalid finding entry.")
            page,check,state=(row.get(k) for k in ("page","check","state"))
            if (not all(isinstance(x,str) for x in (page,check,state))
                or check not in CHECK_LABELS or state not in STATES
                or (page,check) in seen
                or (page=="Sample" and check!="Cross-page consistency")
                or (page!="Sample" and (page not in ids or check=="Cross-page consistency"))):
                raise ValueError("Invalid finding vocabulary or identity.")
            if page in ids:
                if check in ("Response coverage","Markup coverage"):
                    raise ValueError("Complete report has incomplete evidence.")
                inventory[page].add(check)
            seen.add((page,check))
            result[check,state]+=1
        for labels in inventory.values():
            if not REQUIRED_DOCUMENT_CHECKS.issubset(labels):
                raise ValueError("Missing required document findings.")
            actual_csp = labels & (CSP_POLICY_CHECKS | CSP_ABSENT_CHECKS)
            if actual_csp not in (CSP_POLICY_CHECKS,CSP_ABSENT_CHECKS):
                raise ValueError("Inconsistent CSP finding inventory.")
        if (("Sample","Cross-page consistency") in seen) != (len(ids)>1):
            raise ValueError("Inconsistent sample finding inventory.")
        summary=r.get("summary")
        expected=Counter()
        for (_,state),count in result.items():
            expected[state]+=count
        if (not isinstance(summary,dict) or any(type(v) is not int for v in summary.values())
            or summary!=dict(expected)):
            raise ValueError("Inconsistent finding summary.")
        return result
    a,b=counts(old),counts(new)
    if old.get("origin")!=new.get("origin") or old.get("mode")!=new.get("mode"):
        raise ValueError("Reports need the same origin and review mode.")
    return {"note":"Aggregate check-state counts from structurally validated reports; differing sampled documents can explain changes. This does not authenticate the imported evidence.",
            "changed":[{"check":k[0],"state":k[1],"before":a[k],"after":b[k]} for k in sorted(a.keys()|b.keys()) if a[k]!=b[k]]}

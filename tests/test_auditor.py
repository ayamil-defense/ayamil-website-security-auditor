import json
import socket
import threading
import unittest
from unittest.mock import patch
from auditor.scope import (
    canonical,origin,observed_link,public_ips,ScopeError,Cancelled,
    Page,Reader,MAX_PAGES,MAX_BYTES
)
from auditor.review import audit,run_review,sample,report_json,report_html,compare,csp_directives

class ScopeTests(unittest.TestCase):
    def test_canonical(self):
        self.assertEqual(canonical("https://Example.COM:443/about"),"https://example.com/about")
    def test_blocks(self):
        for url in ["http://example.com","https://localhost","https://127.0.0.1","https://[::1]",
                    "https://u:p@example.com","https://example.com/?t=x","https://example.com/path#x",
                    "https://example.com:8443","https://example.com/a%2f..","https://example.com/a/../b",
                    "https://example.com//b","https://example.com/.hidden","https://example.com/file.zip",
                    "https://example.com/login","https://example.com/account","https://example.com/admin",
                    "https://example.com/a delete","https://a.local","https://a.internal",
                    "https://example.com/wp-admin","https://example.com/api/v1","https://example.com/reset"]:
            with self.subTest(url=url):
                with self.assertRaises(ScopeError):canonical(url)
    def test_links(self):
        base="https://example.com/"
        self.assertEqual(observed_link(base,"/about"),base+"about")
        for href in ["//third.example/a","https://other.example","http://example.com","/admin","/file.js","/a?secret=x","javascript:alert()","#top","/login","/a%2e"]:
            with self.subTest(href=href):self.assertIsNone(observed_link(base,href))
    @staticmethod
    def resolver(*addresses):
        return lambda *_a,**_k:[(socket.AF_INET6 if ":" in a else socket.AF_INET,socket.SOCK_STREAM,0,"",(a,443)) for a in addresses]
    def test_public_dns(self):
        self.assertEqual(public_ips("example.com",self.resolver("8.8.8.8","8.8.8.8")),["8.8.8.8"])
        for addr in ["127.0.0.1","10.1.2.3","169.254.169.254","192.0.2.4","::1","::ffff:8.8.8.8","fe80::1","224.0.0.1","100.64.0.1","fc00::2"]:
            with self.subTest(addr=addr):
                with self.assertRaises(ScopeError):public_ips("example.com",self.resolver("8.8.8.8",addr))
    def test_reader_cancel(self):
        e=threading.Event();e.set()
        with self.assertRaises(Cancelled):Reader(e).read("https://example.com/","https://example.com")
    def test_reader_wrong_origin(self):
        with self.assertRaises(ScopeError):Reader().read("https://other.example/","https://example.com")

class AnalysisTests(unittest.TestCase):
    def setUp(self):
        self.fixture=Page("https://example.com/",200,[("Content-Security-Policy","default-src *; object-src 'none'"),("Set-Cookie","SESSION_SENTINEL=PRIVATE_VALUE; SameSite=None"),("Server","PRIVATE_VERSION"),("Access-Control-Allow-Origin","*")],b'<html><img src="http://example.com/SENSITIVE_RESOURCE"><script>window.__CONFIG__ = {value:"PRIVATE_CONFIG"}; window.postMessage; //# sourceMappingURL=PRIVATE_MAP</script><form action="http://other.example/PRIVATE_FORM"></form><iframe></iframe></html>',"TLSv1.3",10,True,"2026-12-30",True)
    def by_check(self,check):
        return next(x for x in audit(self.fixture,"Document 01")[0] if x.check==check)
    def test_csp(self):
        self.assertEqual(csp_directives("script-src 'self'; SCRIPT-SRC *; object-src 'none'")["script-src"],["'self'"])
        self.assertEqual(self.by_check("CSP script policy").state,"Review")
        self.assertEqual(self.by_check("CSP object-src").state,"Observed")
    def test_mixed(self):self.assertEqual(self.by_check("Mixed content references").state,"Review")
    def test_cookies(self):self.assertIn("SameSite=None without Secure 1",self.by_check("Cookie attributes").evidence)
    def test_cors(self):self.assertEqual(self.by_check("Observed CORS").state,"Review")
    def test_form(self):self.assertIn("1 cross-origin, 1 insecure",self.by_check("Form destinations").evidence)
    def test_tls(self):self.assertEqual(self.by_check("Certificate lifetime").state,"Review")
    def test_map(self):self.assertEqual(self.by_check("Public source-map indicators").state,"Review")
    def test_message(self):self.assertEqual(self.by_check("Cross-window messaging").state,"Review")
    def test_config(self):self.assertEqual(self.by_check("Client configuration indicators").state,"Review")
    def test_no_raw_secrets_or_routes(self):
        r=audit(self.fixture,"Document 01")[0]
        out=str(r)
        for text in ["SESSION_SENTINEL","PRIVATE_VALUE","PRIVATE_CONFIG","PRIVATE_VERSION","PRIVATE_MAP","PRIVATE_FORM","SENSITIVE_RESOURCE"]:
            self.assertNotIn(text,out)
    def test_partial_no_findings(self):
        self.fixture.complete=False
        self.assertEqual(len(audit(self.fixture,"Document 01")[0]),1)
        self.assertEqual(audit(self.fixture,"Document 01")[0][0].state,"Not verified")
    def test_fixture_offline(self):
        with patch("socket.create_connection",side_effect=AssertionError("No sockets in fixture")):
            a=run_review()
        self.assertEqual(a["status"],"complete")
        self.assertEqual(len(a["documents"]),2)
        self.assertGreaterEqual(len(a["findings"]),45)
        self.assertTrue(any(f["check"]=="Cross-page consistency" for f in a["findings"]))
    def test_export_and_compare(self):
        a=run_review()
        b=json.loads(report_json(a))
        self.assertEqual(compare(a,b)["changed"],[])
        self.assertIn("No hidden routes",report_html(a))
        self.assertNotIn("demo=synthetic",report_json(a))
        b["findings"][0]["evidence"]="<script>alert(1)</script>"
        self.assertNotIn("<script>alert(1)</script>",report_html(b))
        b["origin"]="https://other.example"
        with self.assertRaises(ValueError):compare(a,b)
    def test_cancel(self):
        stop=threading.Event();stop.set()
        a=run_review(stop=stop)
        self.assertEqual(a["status"],"cancelled")
    def test_not_authorized(self):
        with self.assertRaises(ScopeError):run_review("https://example.com",demo=False)
    def test_bounded_link_review(self):
        got=[]
        class MockReader:
            def __init__(self,stop):pass
            def read(self,url,expected):
                got.append(url)
                return Page(url,200,[("Content-Type","text/html")],b'<a href="/about">A</a><a href="https://other.example">B</a><a href="/admin">C</a><a href="/services">D</a><a href="/extra">E</a>')
        r=run_review("https://example.com",demo=False,authorized=True,reader_factory=MockReader)
        self.assertEqual(got,["https://example.com/","https://example.com/about","https://example.com/services"])
        self.assertEqual(len(r["documents"]),MAX_PAGES)
    def test_failed_coverage_is_partial(self):
        class MockReader:
            def __init__(self,stop):pass
            def read(self,*a):raise ScopeError("PRIVATE FAILURE DATA")
        r=run_review("https://example.com",demo=False,authorized=True,reader_factory=MockReader)
        self.assertEqual(r["status"],"partial")
        self.assertNotIn("PRIVATE FAILURE",report_json(r))


class ReaderTransportTests(unittest.TestCase):
    class FakeSock:
        def version(self):return "TLSv1.3"
        def getpeercert(self):return {}
        def shutdown(self,*a):pass
    class FakeResponse:
        def __init__(self,status=200,headers=None,body=b"<html>ok</html>"):
            self.status=status
            self.headers=headers if headers is not None else [("Content-Type","text/html"),("Content-Length",str(len(body)))]
            self.body=body
        def getheaders(self):return self.headers
        def getheader(self,key,default=None):return next((v for k,v in self.headers if k.lower()==key.lower()),default)
        def read1(self,n):
            out=self.body[:n];self.body=self.body[n:];return out
    def read_case(self,responses):
        calls=[]
        case=self
        class Connection:
            def __init__(self,host,addr,timeout):
                self.sock=case.FakeSock();calls.append(("connect",host,addr))
            def connect(self):pass
            def request(self,method,path,headers):
                calls.append((method,path,headers))
            def getresponse(self):return responses.pop(0)
            def close(self):pass
        reader=Reader()
        with patch("auditor.scope.PinnedHTTPS",Connection),patch.object(reader,"resolve",return_value=["8.8.8.8"]),patch("auditor.scope.time.monotonic",return_value=80):
            reader.deadline=1000
            reader.last=0
            page=reader.read("https://example.com/","https://example.com")
        return page,calls
    def test_pinned_get_only_and_no_auth(self):
        page,calls=self.read_case([self.FakeResponse()])
        self.assertTrue(page.complete)
        self.assertEqual(calls[0],("connect","example.com","8.8.8.8"))
        self.assertEqual(calls[1][0:2],("GET","/"))
        self.assertNotIn("Cookie",calls[1][2])
        self.assertNotIn("Authorization",calls[1][2])
    def test_redirect_policy(self):
        page,calls=self.read_case([self.FakeResponse(status=302,headers=[("Location","/about")]),self.FakeResponse()])
        self.assertEqual(page.redirects,1)
        self.assertEqual(calls[-1][1],"/about")
        with self.assertRaises(ScopeError):self.read_case([self.FakeResponse(status=302,headers=[("Location","https://other.example/")])])
    def test_body_budget_and_length(self):
        page,_=self.read_case([self.FakeResponse(body=b"x"*(MAX_BYTES+100))])
        self.assertFalse(page.complete);self.assertEqual(len(page.body),MAX_BYTES)
        page,_=self.read_case([self.FakeResponse(headers=[("Content-Type","text/html"),("Content-Length","900")])])
        self.assertFalse(page.complete)
    def test_reject_non_html_and_encoded(self):
        for headers in [[("Content-Type","application/json")],[("Content-Type","text/html"),("Content-Encoding","gzip")]]:
            with self.assertRaises(ScopeError):self.read_case([self.FakeResponse(headers=headers)])
    def test_error_response_not_collected(self):
        page,_=self.read_case([self.FakeResponse(status=403,body=b"SENSITIVE")])
        self.assertEqual(page.body,b"");self.assertEqual(page.headers,[])
        self.assertFalse(page.complete)

if __name__=="__main__":unittest.main()

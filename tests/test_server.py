import unittest,threading,socket,json,base64
from urllib.request import Request,urlopen
from urllib.error import HTTPError
from server import make_server
class HttpTests(unittest.TestCase):
    def setUp(self):
        self.s=make_server(0,":memory:",True);self.t=threading.Thread(target=self.s.serve_forever,daemon=True);self.t.start();self.url=f"http://127.0.0.1:{self.s.server_port}"
    def tearDown(self):
        self.s.shutdown();self.s.server_close();self.t.join(timeout=2)
    def req(self,endpoint,p=None,headers=None):
        h=dict(headers or {})
        if p is not None:h.update({"Content-Type":"application/json","X-Athar-Request":"local"})
        q=Request(self.url+"/api/"+endpoint,data=None if p is None else json.dumps(p).encode(),headers=h)
        with urlopen(q,timeout=40) as r:return json.load(r)
    def test_loopback_and_idle_socket(self):
        with socket.create_connection(("127.0.0.1",self.s.server_port)):
            self.assertTrue(self.req("health")["test"])
        with self.assertRaises(HTTPError) as e:self.req("health",headers={"Host":"example.invalid"})
        self.assertEqual(e.exception.code,403)
        with self.assertRaises(HTTPError) as e:self.req("cases",{},{"Origin":"https://example.invalid"})
        self.assertEqual(e.exception.code,403)
    def test_workflow(self):
        case=self.req("sample",{});c=case["id"];self.assertEqual(case["evidence_count"],5)
        e=case["evidence"][0];data={"case_id":c,"evidence_id":e["id"]}
        self.assertTrue(self.req("verify",data)["ok"])
        self.assertTrue(self.req("custody",{"case_id":c})["verified"]["ok"])
        a=self.req("analyze",{"case_id":c,"method":"all"});self.assertGreater(len(a["timeline"]),10);self.assertTrue(a["conflicts"]);self.assertTrue(a["anomalies"]);self.assertTrue(a["graph"]["nodes"])
        q=self.req("retrieve",{"case_id":c,"question":"login"});self.assertTrue(q["matches"]);self.assertEqual(q["matches"][0]["citation"]["filename"],"fictional_activity.csv")
        self.req("finding",{"case_id":c,"key":a["anomalies"][0]["id"],"status":"confirmed","note":"Synthetic review"})
        self.req("annotate",{"case_id":c,"evidence_id":e["id"],"locator":{"type":"record","index":1},"text":"Synthetic annotation"})
        report=self.req("report",{"case_id":c,"method":"all"});self.assertIn("SHA-256",report["en"]);self.assertIn("أثر",report["ar"]);self.assertIn("Synthetic review",report["en"])
        other=self.req("create",{"title":"Fictional test case"});self.assertNotEqual(other["id"],c)
        with self.assertRaises(HTTPError):self.req("get_evidence",{"case_id":other["id"],"evidence_id":e["id"]})
        b64=base64.b64encode(b"fictional sample line").decode()
        with self.assertRaises(HTTPError):self.req("import",{"case_id":other["id"],"filename":"sample.txt","data":b64,"synthetic":False})
        imported=self.req("import",{"case_id":other["id"],"filename":"sample.txt","data":b64,"synthetic":True,"source":"Generated test"})
        self.assertTrue(self.req("verify",{"case_id":other["id"],"evidence_id":imported["id"]})["ok"])
        self.req("update",{"case_id":other["id"],"title":"Renamed fictional case"});self.req("archive",{"case_id":other["id"]})
        self.assertFalse(any(x["id"]==other["id"] for x in self.req("cases",{})))
if __name__=="__main__":unittest.main()

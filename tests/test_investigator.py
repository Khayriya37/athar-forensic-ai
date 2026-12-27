"""ATHAR synthetic local tests; no real evidence or network."""
import unittest,json
from copy import deepcopy
from unittest.mock import patch
import investigator as inv


def record(index,fields=None,text="",case="CASE-TEST",kind="record",eid="EVID-TEST"):
    return dict(evidence_id=eid,locator=dict(type=kind,index=index),fields=fields or {},text=text,filename="fictional.txt",case_id=case)

class InvestigatorTests(unittest.TestCase):
    def test_case_isolation_and_locator_validation(self):
        r=[record(1,{"action":"test"})]
        result=inv.analyze(r,"CASE-TEST")
        self.assertEqual(result["facts"][0]["citation"]["case_id"],"CASE-TEST")
        self.assertEqual(result["facts"][0]["citation"]["locator"],{"type":"record","index":1})
        with self.assertRaises(ValueError):inv.analyze(r,"OTHER-CASE")
        with self.assertRaises(ValueError):inv.retrieve(r+[record(2,case="CASE-OTHER")],"test")
        with self.assertRaises(ValueError):inv.analyze(r+r)
        with self.assertRaises(ValueError):inv.analyze([record(0)])
        with self.assertRaises(ValueError):inv.analyze([record(1,kind="unknown")])

    def test_timestamp_normalization_no_guess(self):
        records=[record(1,{"timestamp":"2027-01-03T08:00:00+03:00","action":"file review"}),
                 record(2,{"timestamp":"2027-01-03 05:30:00","action":"record"}),
                 record(3,{"timestamp":"2027-01-03","action":"record"}),
                 record(4,{"timestamp":"03/01/2027 12:00","action":"record"}),
                 record(5,{"timestamp":"2027-01-03T04:00:00Z","action":"record"})]
        result=inv.analyze(records,"CASE-TEST")
        by={e["locator"]["index"]:e for e in result["events"]}
        self.assertEqual(by[1]["timestamp"],"2027-01-03T05:00:00+00:00")
        self.assertIsNone(by[2]["timestamp"]);self.assertEqual(by[2]["timezone_status"],"unknown_timezone")
        self.assertEqual(by[3]["timezone_status"],"date_only");self.assertEqual(by[4]["timezone_status"],"invalid")
        self.assertEqual([e["locator"]["index"] for e in result["timeline"]][:2],[5,1])
        assumed=inv.analyze(records,"CASE-TEST",timezone="Asia/Bahrain")
        ev=next(e for e in assumed["events"] if e["locator"]["index"]==2)
        self.assertEqual(ev["timestamp"],"2027-01-03T02:30:00+00:00")
        self.assertEqual(ev["timezone_status"],"assumed_timezone")
        self.assertTrue(ev["timezone_warning"])
        self.assertEqual(inv._timestamp("2027-01-03T08:00:00","AST")["status"],"unknown_timezone")

    def test_text_page_arabic_and_fields(self):
        rows=[record(1,{},"2027-01-03T10:00:00+03:00 action=review device=fictional account=example file=sample.txt duration_ms=20",kind="line"),
              record(2,{"الوقت":"2027-01-03T09:00:00+03:00","الملف":"ملف افتراضي","الجهاز":"جهاز افتراضي","الحدث":"مراجعة"},kind="page")]
        a=inv.analyse(rows,"CASE-TEST")
        self.assertEqual(len(a["events"]),2)
        x,y=a["events"]
        self.assertEqual(x["timestamp"],"2027-01-03T07:00:00+00:00")
        self.assertEqual(x["device"],"fictional")
        self.assertEqual(x["numeric"]["duration_ms"],20)
        self.assertEqual(y["file"],"ملف افتراضي")
        self.assertEqual(y["locator"],{"type":"page","index":2})
        node_types={n["type"] for n in a["graph"]["nodes"]}
        self.assertTrue({"device","account","file","event","timestamp","evidence","document"}<=node_types)
        self.assertTrue(all(n["citation"] for n in a["graph"]["nodes"]))
        ids={n["id"] for n in a["graph"]["nodes"]}
        self.assertTrue(all(e["source"] in ids and e["target"] in ids for e in a["graph"]["edges"]))

    def test_timestamp_conflicts_and_same_instant(self):
        rows=[record(1,{"event_id":"FIC-001","timestamp":"2027-01-03T08:00:00+03:00"}),
              record(2,{"event_id":"FIC-001","timestamp":"2027-01-03T05:00:00Z"}),
              record(3,{"event_id":"FIC-001","timestamp":"2027-01-03T06:00:00Z"}),
              record(4,{"event_id":"FIC-002","timestamp":"2027-01-03T07:00:00Z","event_time":"2027-01-03T08:00:00Z"})]
        r=inv.analyze(rows[:2],"CASE-TEST");self.assertEqual(len(r["conflicts"]),0)
        r=inv.analyze(rows,"CASE-TEST")
        self.assertEqual({c["type"] for c in r["conflicts"]},{"timestamp_conflict","timestamp_fields"})
        self.assertEqual(len(r["hypotheses"]),2)
        self.assertTrue(all(h["status"]=="hypothesis" for h in r["hypotheses"]))
        self.assertTrue(all(x["status"]=="observed" for x in r["facts"]))

    def test_lexical_retrieval_and_abstention(self):
        rows=[record(1,{"file":"fictional-midyear.txt"},"File midyear review"),
              record(2,{"device":"synthetic-workstation"},"Device health observation"),
              record(3,{"account":"fictional-account"},"Account sign-in record")]
        r=inv.retrieve(rows,"ابحث عن ملف","CASE-TEST",2)
        self.assertEqual(r["matches"][0]["citation"]["locator"]["index"],1)
        self.assertIn("fictional.txt",r["answer"]["en"])
        self.assertEqual(r["unsupported_claims"],0)
        no=inv.retrieve(rows,"qzznonexistentterm","CASE-TEST")
        self.assertFalse(no["matches"]);self.assertIn("No matching evidence",no["answer"]["en"])
        r=inv.retrieve(rows,"synthetic-workstation","CASE-TEST")
        self.assertEqual(r["matches"][0]["citation"]["locator"]["index"],2)

    def test_display_redaction_does_not_modify_input(self):
        rows=[record(1,{"action":"review","password":"fictional-password-string","account":"fictional-user"},
                     "password=DEMOSECRETXYZ api_key=DEMOAPIKEY bearer MOCKTOKEN foo@example.invalid fictional review")]
        before=deepcopy(rows);a=inv.analyze(rows,"CASE-TEST",question="review")
        self.assertEqual(rows,before)
        serialized=json.dumps(a)
        for v in ("DEMOSECRETXYZ","DEMOAPIKEY","MOCKTOKEN","foo@example.invalid","fictional-password-string"):
            self.assertNotIn(v,serialized)
        self.assertIn("redacted",serialized)

    def test_statistical_outlier_has_citation_and_hypothesis(self):
        rows=[record(i+1,{"duration_ms":x,"action":"synthetic review"}) for i,x in enumerate([98,99,100,101,102,103,99,900])]
        r=inv.analyze(rows,"CASE-TEST")
        self.assertEqual(r["methods_used"],["statistical"])
        anomalies=r["anomalies"];self.assertTrue(anomalies)
        self.assertEqual(anomalies[0]["citation"]["locator"]["index"],8)
        self.assertEqual(anomalies[0]["status"],"requires_review")
        self.assertEqual(r["unsupported_claims"],0)
        self.assertTrue(any(h["type"]=="numeric_atypicality" for h in r["hypotheses"]))

    def test_fixed_conventional_rule_baseline(self):
        rows=[record(1,{"duration_ms":159.9,"action":"fictional"}),
              record(2,{"duration_ms":160,"action":"fictional"}),
              record(3,{"duration_seconds":.20,"action":"fictional"}),
              record(4,{"size":999999999,"action":"fictional"})]
        r=inv.analyze(rows,"CASE-TEST",method="rule")
        self.assertEqual(r["methods_used"],["rule"])
        self.assertEqual({a["locator"]["index"] if "locator" in a else a["citation"]["locator"]["index"] for a in r["anomalies"]},{2,3})
        self.assertTrue(all(a["method"]=="rule" for a in r["anomalies"]))
        self.assertIn("rule",inv.capabilities()["methods"])
        absent=inv.analyze(rows[3:],"CASE-TEST",method="rule")
        self.assertIn("rule",absent["methods_skipped"]);self.assertFalse(absent["anomalies"])

    def test_optional_methods_no_fabrication(self):
        d=inv.synthetic_dataset(12,25)
        with patch.object(inv,"_ml",return_value=None):
            out=inv.analyze(d["records"],"synthetic-benchmark",method="all")
            self.assertIn("isolation_forest",out["methods_skipped"]);self.assertIn("lof",out["methods_skipped"])
            self.assertFalse(any(a["method"] not in ("rule","statistical") for a in out["anomalies"]))
            self.assertEqual(set(out["methods_used"]),{"rule","statistical"})
        if inv.capabilities()["isolation_forest"]:
            result=inv.analyze(d["records"],"synthetic-benchmark",method="all")
            self.assertEqual(set(result["methods_used"]),{"rule","statistical","isolation_forest","lof"})
            self.assertFalse(result["ai_enabled"])

    def test_benchmark_labels_and_reproducibility(self):
        d=inv.synthetic_dataset(42,40);self.assertEqual(d,inv.synthetic_dataset(42,40))
        for r in d["records"]:
            self.assertNotIn("label",r);self.assertNotIn("truth",r);self.assertNotIn("label",r["fields"])
        a=inv.analyze(d["records"],"synthetic-benchmark")
        records=deepcopy(d["records"])
        for r in records:r["truth"]="misleading";r["fields"]["label"]=1
        b=inv.analyze(records,"synthetic-benchmark")
        self.assertEqual(a["anomalies"],b["anomalies"])
        bench=inv.benchmark(42,40)
        self.assertIn("rule",{s["method"] for s in bench["strategies"]})
        for s in bench["strategies"]:
            if s["status"]!="evaluated":continue
            c=s["confusion_matrix"];self.assertEqual(sum(c.values()),40)
            self.assertEqual(s["accuracy"],round(100*(c["tp"]+c["tn"])/40,3))
            self.assertEqual(s["false_positives"],c["fp"])
            self.assertGreater(s["runtime_ms"],0);self.assertGreater(s["peak_memory_kb"],0)
        self.assertGreater(bench["retrieval"]["recall_at_k"],0)
        self.assertTrue(bench["retrieval"]["abstention_verified"])
        self.assertEqual(bench["unsupported_claims"],0)
        json.dumps(bench,allow_nan=False)

    def test_empty_and_invalid_bounds(self):
        a=inv.analyze([],"CASE-TEST")
        self.assertEqual(a["metrics"]["records"],0);self.assertFalse(a["events"]);self.assertTrue(a["warnings"])
        with self.assertRaises(ValueError):inv.analyze([record(1)],method="fake")
        with self.assertRaises(ValueError):inv.analyze([record(1)],timezone="unknown-zone")
        with self.assertRaises(ValueError):inv.synthetic_dataset(42,501)
        with self.assertRaises(ValueError):inv.retrieve([record(1)],"")
        json.dumps(a,allow_nan=False)

if __name__=="__main__":unittest.main()

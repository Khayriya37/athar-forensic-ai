"""ATHAR isolated, synthetic-only forensic research interface; no network inference."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit, parse_qs
import argparse,base64,binascii,json,os,threading,webbrowser,datetime
from vault import Vault
from investigator import benchmark
from providers import ExtractiveProvider

ROOT=Path(__file__).resolve().parent
VERSION="0.1.0"
MIME={"/":("index.html","text/html; charset=utf-8"),"/app.js":("app.js","application/javascript; charset=utf-8"),"/style.css":("style.css","text/css; charset=utf-8")}
CSP="default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'"
MAX_BODY=7*1024*1024+65536
def _field(p,key,limit=500,default=""):
    v=p.get(key,default)
    if not isinstance(v,str) or len(v)>limit:raise ValueError("Invalid "+key)
    return v.strip()
def _case(p):return _field(p,"case_id",80)
def _evidence(p):return _field(p,"evidence_id",80)
def _safe_id(v):return str(v or "")
def _reach(obj,key,default=None):return obj.get(key,default) if isinstance(obj,dict) else default
def format_report(case,analysis,custody,verified,lang):
    ar=lang=="ar"
    def hd(en,artext):return artext if ar else en
    def label(x):
        if not isinstance(x,dict):return str(x)
        return str(x.get("text_ar" if ar else "text") or x.get("reason_ar" if ar else "reason") or x.get("text") or x.get("reason") or x.get("message") or x.get("summary") or x.get("description") or x.get("status") or x)
    def refs(x):
        if not isinstance(x,dict):return ""
        cs=x.get("citations") or ([x["citation"]] if x.get("citation") else [])
        return " | ".join(c.get("label") or f"{c.get('filename','')} · {c.get('locator',{}).get('type','record')} {c.get('locator',{}).get('index','')}" for c in cs if isinstance(c,dict))
    def section(title,rows,limit=100,render=None):
        items.append("## "+title)
        if not rows:items.append(hd("No recorded items in this section.","لا توجد عناصر مسجلة في هذا القسم."))
        for x in rows[:limit]:
            items.append("- "+(render(x) if render else label(x)+(f" [{refs(x)}]" if refs(x) else "")))
        if len(rows)>limit:items.append(hd("Display limited to first ","العرض محدود بأول ")+str(limit)+hd(" records; inspect the original case for the complete list."," سجل؛ راجع القضية للقائمة الكاملة."))
    title=hd("ATHAR | Digital forensic research report","أثر | تقرير البحث الجنائي الرقمي")
    items=[f"# {title}",hd("INDEPENDENT SYNTHETIC RESEARCH • NOT AN OPERATIONAL OR LEGAL FINDING","بحث اصطناعي مستقل • ليس نتيجة تشغيلية أو قانونية"),f"## {hd('Case','القضية')}",f"- ID: {case.get('id',case.get('case_id'))}",f"- {hd('Title','العنوان')}: {case.get('title')}",f"- {hd('Status / priority','الحالة / الأولوية')}: {case.get('status')} / {case.get('priority')}",f"## {hd('Executive summary','الملخص التنفيذي')}",str(analysis.get("summary",{}).get(lang,"")),hd("Evidence references: ","مراجع الأدلة: ")+" | ".join(c.get("label","") for c in analysis.get("summary_citations",[])[:10] if isinstance(c,dict)),f"## {hd('Evidence inventory and provenance','جرد الأدلة ومصدرها')}"]
    for e in case.get("evidence",[]):
        items.extend([f"- {e.get('filename')} · {e.get('size')} bytes · {e.get('source')} · {e.get('parse_status')}",f"  SHA-256: {e.get('sha256')}",f"  ID: {e.get('id',e.get('evidence_id'))}"])
    items.extend([f"## {hd('Methodology','المنهجية')}",f"- {hd('Applied methods','الطرق المطبقة')}: {', '.join(analysis.get('methods_used',[])) or analysis.get('method')}",hd("Case-scoped extraction, explicit UTC normalization, lexical retrieval and numerical cohort screening. No generative model. Statistical flags are not accusations.","استخراج ضمن القضية وتوحيد UTC واسترجاع معجمي وفحص مجموعات رقمية. لا نموذج توليدي. العلامات الإحصائية ليست اتهامات.")])
    section(hd("Timeline (UTC if resolved)","الجدول الزمني (UTC إن حسم)"),analysis.get("timeline",[]),200,lambda e:f"{e.get('timestamp') or e.get('raw_timestamp') or 'Unresolved'} · {e.get('action')} · [{refs(e)}]")
    for k,en,artext in [("facts","Observed evidence","ملاحظات الأدلة"),("hypotheses","Hypotheses","فرضيات"),("conflicts","Conflicting observations","ملاحظات متعارضة"),("anomalies","Statistical flags","مؤشرات إحصائية"),("warnings","Warnings","تحذيرات"),("missing_information","Missing information","معلومات مفقودة")]:
        section(hd(en,artext),analysis.get(k,[]))
    section(hd("Investigator notes","ملاحظات المحقق"),case.get("notes",[]),100,lambda x:f"{x.get('created_at',x.get('timestamp',''))} · {x.get('text',x.get('note',''))}")
    section(hd("Finding dispositions","قرارات النتائج"),case.get("findings",[]),100,lambda x:f"{x.get('key',x.get('finding_key',''))} · {x.get('status')} · {x.get('note','')}")
    section(hd("Timeline annotations","تعليقات الخط الزمني"),case.get("annotations",[]),100,lambda x:f"{x.get('evidence_id')} · {x.get('locator')} · {x.get('text',x.get('note',''))}")
    items.extend(["## "+hd("Chain of custody verification","التحقق من سلسلة الحيازة"),hd("Local chain status: ","حالة السلسلة المحلية: ")+str(verified.get("status",verified.get("ok"))),hd("Head hash: ","تجزئة الرأس: ")+str(verified.get("head_hash","")),str(verified.get("limitation",""))])
    section(hd("Custody activity","نشاط الحيازة"),custody,200,lambda x:f"#{x.get('seq')} · {x.get('timestamp')} · {x.get('action')} · {x.get('evidence_id') or 'case'} · SHA-256 {x.get('hash')}")
    items.extend(["## "+hd("Limitations","القيود"),hd("No ground truth for imported samples; source claims are not independently verified. Local hash verification proves byte consistency, not authenticity. SQLite is not encrypted or court-certified. No cloud, real government data or actual device acquisition.","لا توجد حقيقة مرجعية للعينات المستوردة؛ الادعاءات غير متحققة مستقلاً. تجزئة الملف تثبت اتساق البايتات لا أصالة المصدر. قاعدة البيانات غير مشفرة ولا معتمدة قضائياً. لا خدمات سحابية أو بيانات حكومية حقيقية أو استخراج أجهزة.")])
    return "\n\n".join(items)+"\n"

class Lab:
    def __init__(self,path,test=False):
        self.vault=Vault(path); self.lock=threading.RLock();self.test=test;self.provider=ExtractiveProvider()
    def act(self,route,p):
        with self.lock:
            v=self.vault;c=_case(p)
            if route=="/api/cases":return v.list_cases(_field(p,"query",200),bool(p.get("include_archived",False)))
            if route=="/api/create":return v.create_case(_field(p,"title",160),_field(p,"description",4000),_field(p,"priority",20,"medium"),_field(p,"status",20,"open"),synthetic=True)
            if route=="/api/sample":
                case=v.sample_case(); ident=case["id"]
                for filename in ("fictional_performance.csv","fictional_clock_discrepancy.json"):
                    v.import_evidence(ident,filename,(ROOT/"examples"/filename).read_bytes(),source="ATHAR generated fictional training dataset",synthetic=True,authorized=True)
                return v.get_case(ident)
            if route=="/api/case":return v.get_case(c)
            if route=="/api/update":
                allowed={k:p[k] for k in ("title","description","priority","status") if k in p}
                return v.update_case(c,**allowed)
            if route=="/api/archive":return v.archive_case(c)
            if route=="/api/note":return v.add_note(c,_field(p,"text",4000))
            if route=="/api/evidence":return v.list_evidence(c)
            if route=="/api/get_evidence":return v.get_evidence(c,_evidence(p))
            if route=="/api/import":
                if p.get("synthetic") is not True:raise ValueError("Confirm synthetic research data only.")
                try:data=base64.b64decode(_field(p,"data",MAX_BODY),validate=True)
                except (binascii.Error,ValueError):raise ValueError("Invalid encoded file")
                return v.import_evidence(c,_field(p,"filename",160),data,source=_field(p,"source",200,"User supplied synthetic exercise"),synthetic=True,authorized=True)
            if route=="/api/verify":return v.verify_evidence(c,_evidence(p))
            if route=="/api/custody":return {"records":v.custody(c),"verified":v.verify_custody(c)}
            if route=="/api/annotate":return v.annotate(c,_evidence(p),p.get("locator"),_field(p,"text",2000))
            if route=="/api/finding":return v.set_finding(c,_field(p,"key",160),_field(p,"status",40),_field(p,"note",2000))
            if route in ("/api/analyze","/api/retrieve","/api/report"):
                case=v.get_case(c);records=v.records(c)
                tz=_field(p,"timezone",30) or None;method=_field(p,"method",30,"all")
                if route=="/api/retrieve":return self.provider.retrieve(records,_field(p,"question",400),case_id=c,limit=8)
                result=self.provider.analyze(records,case_id=c,timezone=tz,method=method)
                if route=="/api/analyze":return result
                return {"en":format_report(case,result,v.custody(c),v.verify_custody(c),"en"),"ar":format_report(case,result,v.custody(c),v.verify_custody(c),"ar")}
            if route=="/api/benchmark":
                return benchmark(int(p.get("seed",42)),int(p.get("count",80)))
            raise ValueError("Unknown operation")
class Handler(BaseHTTPRequestHandler):
    server_version="ATHAR/0.1"
    def setup(self):super().setup();self.connection.settimeout(20)
    def log_message(self,*args):pass
    def allowed(self):
        host=f"127.0.0.1:{self.server.server_port}"
        return self.headers.get("Host")==host and self.headers.get("Origin",f"http://{host}")==f"http://{host}"
    def respond_headers(self,status,kind,size):
        self.send_response(status);self.send_header("Content-Type",kind);self.send_header("Content-Length",str(size));self.send_header("Cache-Control","no-store");self.send_header("X-Content-Type-Options","nosniff");self.send_header("Referrer-Policy","no-referrer");self.send_header("Content-Security-Policy",CSP);self.end_headers()
    def out(self,val,status=200):
        data=json.dumps(val,ensure_ascii=False,allow_nan=False,default=str).encode("utf-8")
        self.respond_headers(status,"application/json; charset=utf-8",len(data));self.wfile.write(data)
    def do_GET(self):
        if not self.allowed():return self.out({"error":"Local origin only"},403)
        route=urlsplit(self.path).path
        if route in MIME:
            name,kind=MIME[route];data=(ROOT/"web"/name).read_bytes();self.respond_headers(200,kind,len(data));self.wfile.write(data)
        elif route=="/api/health":self.out({"app":"ATHAR","version":VERSION,"offline":True,"synthetic_only":True,"test":self.server.lab.test})
        elif route=="/api/bootstrap":self.out({"test":self.server.lab.test,"capabilities":self.server.lab.provider.capabilities(),"version":VERSION})
        else:self.out({"error":"Not found"},404)
    def do_POST(self):
        if not self.allowed() or self.headers.get("X-Athar-Request")!="local":return self.out({"error":"Local app request required"},403)
        if not self.headers.get("Content-Type","").startswith("application/json"):return self.out({"error":"JSON required"},415)
        try:
            size=int(self.headers.get("Content-Length","0"))
            if not 0<size<=MAX_BODY:raise ValueError("Invalid request size")
            p=json.loads(self.rfile.read(size))
            if not isinstance(p,dict):raise ValueError("Object required")
            self.out(self.server.lab.act(urlsplit(self.path).path,p))
        except (TypeError,ValueError,KeyError,OverflowError) as e:self.out({"error":str(e)[:250]},400)
        except Exception as e:
            # Never expose evidence contents or local paths.
            self.out({"error":"Local operation failed; see verification tests."},500)
def make_server(port=8784,path=":memory:",test=False):
    s=ThreadingHTTPServer(("127.0.0.1",port),Handler);s.lab=Lab(path,test);return s
def main():
    p=argparse.ArgumentParser();p.add_argument("--port",type=int,default=8784);p.add_argument("--data-dir",type=Path);p.add_argument("--test-server",action="store_true");p.add_argument("--no-open",action="store_true");a=p.parse_args()
    d=a.data_dir or Path(os.environ.get("LOCALAPPDATA",Path.home()))/"AtharResearch"
    if not a.test_server:d.mkdir(parents=True,exist_ok=True)
    path=":memory:" if a.test_server else str(d/"athar.sqlite3")
    try:s=make_server(a.port,path,a.test_server)
    except OSError:
        if not a.test_server and not a.no_open:
            from urllib.request import urlopen
            try:
                with urlopen(f"http://127.0.0.1:{a.port}/api/health",timeout=3) as r:h=json.load(r)
                if h.get("app")=="ATHAR" and not h.get("test"):webbrowser.open(f"http://127.0.0.1:{a.port}/");return
            except Exception:pass
        raise SystemExit("ATHAR port unavailable")
    url=f"http://127.0.0.1:{s.server_port}/";print("ATHAR synthetic research:",url,flush=True)
    if not a.no_open:threading.Timer(.5,lambda:webbrowser.open(url)).start()
    try:s.serve_forever()
    except KeyboardInterrupt:pass
    finally:s.server_close()
if __name__=="__main__":main()

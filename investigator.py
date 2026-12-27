"""ATHAR local extractive forensic research engine, no generative AI or network.

Case-separated input comes from authorised local vault records. Observed content
is a record statement, never proof of the alleged event or actor. Examples are
fictional. Keep original evidence in the vault; all displayed excerpts are bounded.
"""
from __future__ import annotations
from collections import Counter,defaultdict
from datetime import datetime,timedelta,timezone as tz
from functools import lru_cache
from hashlib import sha256
from math import isfinite,log
from random import Random
from statistics import median,mean
from time import perf_counter
from threading import Lock
from copy import deepcopy
import re,json,tracemalloc,os

VERSION="1.0.0"
MAX_RECORDS=5000
MAX_TEXT=8000
MAX_DISPLAY=1000
MAX_NUMERIC_FIELDS=12
METHODS=("rule","statistical","isolation_forest","lof","all")
RULE_THRESHOLDS={"duration_ms":160.0,"latency_ms":160.0,"response_time_ms":160.0,"elapsed_ms":160.0,"duration_seconds":.160}
BENCH_LOCK=Lock()

@lru_cache(maxsize=1)
def _ml():
    try:
        # The local optional models are single-job; avoid joblib's physical-
        # CPU discovery subprocess on Windows in this bounded research mode.
        os.environ.setdefault('LOKY_MAX_CPU_COUNT','1')
        import sklearn,numpy as np
        from sklearn.ensemble import IsolationForest
        from sklearn.neighbors import LocalOutlierFactor
        return sklearn.__version__,np,IsolationForest,LocalOutlierFactor
    except (ImportError,OSError,RuntimeError,ValueError):
        return None

def capabilities():
    m=_ml()
    return dict(engine_version=VERSION,ai_enabled=False,local_ai_model=False,model="No generative model; deterministic extractive reasoning",
      rule=True,statistical=True,isolation_forest=m is not None,lof=m is not None,scikit_learn=m[0] if m else None,
      methods=["rule","statistical"]+(["isolation_forest","lof","all"] if m else ["all"]),
      limitation="No cloud AI, no network or operational decisions. Optional installed scikit-learn modules are unsupervised numeric screening methods, not a local language model.")

def _clean(value,maxlen=1200):
    """Bounded display redaction, not original evidence modification.
    Deliberately strip common credential patterns and email addresses; no claim
    that all sensitive content can be recognized by pattern matching."""
    value=str(value or "")[:MAX_TEXT]
    value=re.sub(r'(?i)\b(password|passwd|secret|api[_ -]?key|access[_ -]?token|auth[_ -]?token|authorization|credential)\s*[:=]\s*(?:"[^"]*"|\'[^\']*\'|[^\s,;]+)',r'\1=[redacted]',value)
    value=re.sub(r'(?i)\bbearer\s+[A-Za-z0-9_.~+/\-=]+','Bearer [redacted]',value)
    value=re.sub(r'(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b','[email redacted]',value)
    value=re.sub(r'[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]',' ',value)
    return value[:maxlen]

AR_FIELDS={
 "الوقت":"timestamp","وقت":"timestamp","وقت الحدث":"timestamp","التوقيت":"timestamp",
 "التاريخ":"date","تاريخ":"date","تاريخ ووقت":"timestamp","المنطقة الزمنية":"timezone",
 "الحدث":"action","نوع الحدث":"action","النشاط":"action","العملية":"action","معرف الحدث":"event_id",
 "الجهاز":"device","معرف الجهاز":"device_id","الحساب":"account","المستخدم":"account","اسم المستخدم":"account",
 "الملف":"file","اسم الملف":"file_name","المستند":"document","الحالة":"status","النتيجة":"result",
 "المدة":"duration","الحجم":"size","العدد":"count","القيمة":"value",
}
def _key(v):
    text=str(v).strip().lower()
    if text in AR_FIELDS:return AR_FIELDS[text]
    return re.sub(r"[^0-9a-z_]+","_",text).strip("_")

def _sid(prefix,*values):
    return prefix+"-"+sha256(repr(values).encode("utf-8")).hexdigest()[:16]

def _int(v,label,lo,hi):
    if isinstance(v,bool):raise ValueError(f"{label} must be an integer.")
    try:n=float(v)
    except (ValueError,TypeError,OverflowError):raise ValueError(f"{label} must be an integer.") from None
    if not isfinite(n) or not n.is_integer() or not lo<=n<=hi:raise ValueError(f"{label} must be between {lo} and {hi}.")
    return int(n)

def _records(evidence,case_id=None):
    """Case-specific records. The vault/server must enforce case ownership."""
    if isinstance(evidence,dict):
        evidence=evidence.get("records")
    if not isinstance(evidence,list) or len(evidence)>MAX_RECORDS:
        raise ValueError(f"Evidence must be a list of at most {MAX_RECORDS} parsed records.")
    if case_id is not None and (not isinstance(case_id,str) or not 1<=len(case_id)<=120):
        raise ValueError("Case identifier must be text of 1–120 characters.")
    result=[];seen=set();observed_cases=set()
    for r in evidence:
        if not isinstance(r,dict):raise ValueError("Each parsed evidence record must be an object.")
        if r.get("case_id") is not None:
            rc=r["case_id"]
            if not isinstance(rc,str) or (case_id is not None and rc!=case_id):raise ValueError("Record belongs to a different case.")
            observed_cases.add(rc)
        eid=r.get("evidence_id");loc=r.get("locator")
        if not isinstance(eid,str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,120}",eid):
            raise ValueError("Invalid case evidence identifier.")
        if not isinstance(loc,dict) or loc.get("type") not in ("line","record","page"):
            raise ValueError("Citation locator must be line, record or page.")
        index=_int(loc.get("index"),"Locator index",1,10000000)
        key=(eid,loc["type"],index)
        if key in seen:raise ValueError("Duplicate evidence locator.")
        seen.add(key)
        filename=_clean(str(r.get("filename") or "evidence").replace("\\","/").split("/")[-1],200)
        text=r.get("text","")
        if not isinstance(text,str):text=str(text)
        fields=r.get("fields") or {}
        if not isinstance(fields,dict):raise ValueError("Parsed fields must be an object.")
        projection={}
        # Preserve only bounded simple keys/values. Raw credential fields
        # never enter the retrieval index or graph.
        for k,v in list(fields.items())[:100]:
            k=_key(k)
            if not k or len(k)>80 or re.search(r"password|passwd|secret|credential|token|authorization|api_key|private_key",k):continue
            if isinstance(v,(str,int,float,bool)) and not (isinstance(v,float) and not isfinite(v)):
                projection[k]=_clean(v,500) if isinstance(v,str) else v
        citation=dict(id=f"{eid}:{loc['type']}:{index}",case_id=case_id,evidence_id=eid,locator=dict(type=loc["type"],index=index),
                      filename=filename,label=f"{filename} · {loc['type']} {index}")
        result.append(dict(evidence_id=eid,locator=citation["locator"],filename=filename,citation=citation,
                           text=_clean(text,MAX_TEXT),fields=projection))
    if len(observed_cases)>1:raise ValueError("Cross-case evidence cannot be combined.")
    if case_id is None and len(observed_cases)==1:
        case_id=next(iter(observed_cases))
        for r in result:r["citation"]["case_id"]=case_id
    return result,case_id

ISO_RE=re.compile(r"\b(?:19|20)\d{2}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2}(?:[.,]\d{1,6})?)?(?:Z|[+-]\d{2}:?\d{2})?\b",re.I)
KV_RE=re.compile(r"\b([A-Za-z_][A-Za-z0-9_.-]{0,50})\s*=\s*(?:\"([^\"]{1,250})\"|'([^']{1,250})'|([^\s,;]{1,250}))")
ALIASES={
 "timestamp":("timestamp","event_time","datetime","date_time","observed_at","time","ts","utc_timestamp","occurred_at"),
 "action":("action","event","event_type","activity","operation","type"),
 "device":("device","device_id","host","hostname","machine","asset"),
 "account":("account","account_id","user","username","actor","principal"),
 "file":("file","file_name","filepath","file_path","document_name"),
 "document":("document","document_id","record_document"),
 "record_event_id":("event_id","record_event_id","activity_id","event_ref"),
 "status":("status","result","outcome"),
}
NUMERIC_KEYS={"value","amount","count","size","bytes","duration","duration_ms","duration_seconds","latency","latency_ms","quantity","score","total","file_size","response_time","response_time_ms","requests","request_count","elapsed","elapsed_ms","volume","length","transfer_size","events_count"}

def _recognized_fields(record):
    f=dict(record["fields"])
    # Only explicit key=value fields from text; never infer identifiers from
    # arbitrary strings or correlate people by names. Timestamp prefix is
    # separately observed as an ISO-looking value.
    allowed=set(NUMERIC_KEYS)|{"date","timezone","tz","epoch","epoch_ms","timestamp_ms"}
    for aliases in ALIASES.values():allowed.update(aliases)
    for m in KV_RE.finditer(record["text"][:MAX_TEXT]):
        key=_key(m.group(1));value=next((x for x in m.groups()[1:] if x is not None),"")
        if key in allowed and key not in f:f[key]=_clean(value,500)
    return f

def _pick(f,keys):
    return next((f[k] for k in keys if k in f and f[k] is not None and str(f[k]).strip()),None)

def _timezone(value):
    if value in (None,"","unknown"):return None
    if not isinstance(value,str):raise ValueError("Select UTC, Asia/Bahrain or a signed HH:MM offset.")
    s=value.strip()
    if s in ("UTC","Z","+00:00","GMT"):return tz.utc
    if s in ("Asia/Bahrain","+03:00"):return tz(timedelta(hours=3),"Asia/Bahrain")
    m=re.fullmatch(r"([+-])(\d{2}):(\d{2})",s)
    if m and int(m.group(2))<=14 and int(m.group(3))<60 and (int(m.group(2))<14 or int(m.group(3))==0):
        minutes=(int(m.group(2))*60+int(m.group(3)))*(1 if m.group(1)=="+" else -1)
        return tz(timedelta(minutes=minutes))
    raise ValueError("Select UTC, Asia/Bahrain or a signed HH:MM offset.")

def _timestamp(raw,source_tz=None,epoch_unit=None,assumed_tz=None):
    """Return raw, normalized UTC, provenance status and warning."""
    if raw is None:return dict(raw=None,normalized=None,status="missing",warning="Timestamp is missing.")
    text=_clean(raw,200);d=None
    if epoch_unit:
        try:
            n=float(raw)/(1000 if epoch_unit=="milliseconds" else 1)
            if not isfinite(n):raise ValueError
            d=datetime.fromtimestamp(n,tz=tz.utc)
        except (ValueError,TypeError,OverflowError,OSError):
            return dict(raw=text,normalized=None,status="invalid",warning="Invalid explicit epoch timestamp.")
    else:
        # Date-only input is not an observed time of day.
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}",text):
            return dict(raw=text,normalized=None,status="date_only",warning="Date-only record does not establish time of day.")
        try:
            if not re.match(r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}",text):raise ValueError
            d=datetime.fromisoformat(text.replace("z","Z").replace(",","."))
        except (ValueError,TypeError):
            return dict(raw=text,normalized=None,status="invalid",warning="Timestamp format is ambiguous or unsupported; raw value retained.")
    if not 1970<=d.year<=2100:return dict(raw=text,normalized=None,status="invalid",warning="Timestamp outside supported research date range.")
    status="explicit"
    if d.tzinfo is None:
        t=None
        if source_tz:
            try:t=_timezone(source_tz)
            except ValueError:pass
        if t is not None:status="record_timezone"
        elif assumed_tz is not None:t=assumed_tz;status="assumed_timezone"
        else:return dict(raw=text,normalized=None,status="unknown_timezone",warning="Timezone unknown; no UTC instant inferred.")
        d=d.replace(tzinfo=t)
    return dict(raw=text,normalized=d.astimezone(tz.utc).isoformat(),status=status,
                warning="User-selected timezone assumption applied to a naive timestamp; verify provenance." if status=="assumed_timezone" else None)

def _event(record,assumed_tz=None):
    f=_recognized_fields(record)
    raw=_pick(f,ALIASES["timestamp"]);epoch=None
    if raw is None:
        for k,unit in (("epoch_ms","milliseconds"),("timestamp_ms","milliseconds"),("epoch","seconds")):
            if k in f:raw=f[k];epoch=unit;break
    if raw is not None and re.fullmatch(r"\d{2}:\d{2}(?::\d{2})?",str(raw)) and "date" in f:
        raw=str(f["date"])+"T"+str(raw)
    if raw is None:
        m=ISO_RE.search(record["text"])
        if m:raw=m.group(0)
        elif f.get("date"):raw=f["date"]
    timestamp=_timestamp(raw,_pick(f,("timezone","tz")),epoch,assumed_tz)
    variants=[]
    for key in ALIASES["timestamp"]:
        if key not in f or f[key]==raw:continue
        candidate=_timestamp(f[key],_pick(f,("timezone","tz")),None,assumed_tz)
        if candidate["normalized"] and candidate["status"]!="assumed_timezone":
            variants.append(dict(field=key,**candidate))
    vals={k:_clean(_pick(f,keys),240) for k,keys in ALIASES.items() if k!="timestamp"}
    vals={k:v for k,v in vals.items() if v}
    numeric={}
    for k in sorted(set(f)&NUMERIC_KEYS):
        if isinstance(f[k],bool):continue
        try:n=float(f[k])
        except (ValueError,TypeError,OverflowError):continue
        if isfinite(n) and abs(n)<=1e15:numeric[k]=n
    if timestamp["raw"] is None and not vals and not numeric:return None
    cid=record["citation"];action=vals.get("action","Recorded entry")
    return dict(id=_sid("EV",cid["case_id"],cid["id"]),type=action,action=action,**{k:v for k,v in vals.items() if k!="action"},
      raw_timestamp=timestamp["raw"],timestamp=timestamp["normalized"],time=timestamp["normalized"] or timestamp["raw"],
      timezone_status=timestamp["status"],timezone_warning=timestamp["warning"],timestamp_variants=variants,numeric=numeric,
      citation=cid,citations=[cid],text=_clean(record["text"],1000),evidence_id=cid["evidence_id"],locator=cid["locator"],filename=cid["filename"])

STOP=set("what when where who how is was were did does do of the a an and or to for in at on with from me show find tell evidence record records about which".split())|set("ما ماذا متى اين كيف من هل في على عن الي الى مع هذا تلك هذه ابحث اعرض دليل الادله".split())
CONCEPTS=(
 ("device","host","hostname","machine","asset","جهاز","اجهزه","حاسوب","كمبيوتر"),
 ("file","filename","document","doc","ملف","ملفات","مستند","مستندات","وثيقه"),
 ("account","user","username","actor","principal","حساب","مستخدم","المستخدم","هويه"),
 ("login","signin","authentication","logon","دخول","الدخول","مصادقه","تسجيل"),
 ("failed","failure","denied","rejected","error","فشل","رفض","خطا","مرفوض"),
 ("timestamp","time","date","datetime","وقت","تاريخ","توقيت","زمن"),
 ("copy","copied","export","transfer","download","نسخ","تصدير","نقل","تحميل"),
 ("delete","deleted","remove","removed","حذف","ازاله","محذوف"),
 ("create","created","write","new","انشاء","اضافه","جديد","كتابه"),
 ("size","bytes","volume","amount","حجم","كميه","مقدار"),
 ("duration","elapsed","latency","مده","زمن","تاخير"),
 ("event","action","activity","operation","حدث","احداث","نشاط","عمليه"),
 ("status","result","outcome","حاله","نتيجه"),
 ("success","successful","accepted","completed","نجاح","ناجح","مكتمل"),
 ("network","connection","networking","شبكه","اتصال"),
 ("report","document","record","سجل","تقرير","وثيقه"),
)
def _tokens(text):
    text=str(text).lower().replace("_"," ")
    text=re.sub(r"[\u064b-\u065f\u0670]","",text)
    text=text.translate(str.maketrans({"أ":"ا","إ":"ا","آ":"ا","ى":"ي","ة":"ه","ؤ":"و","ئ":"ي"}))
    return [x for x in re.findall(r"[^\W_]+",text,re.UNICODE) if x not in STOP and len(x)>1]

def _expanded(query):
    original=set(_tokens(query));expanded=set(original)
    for concepts in CONCEPTS:
        words={x for term in concepts for x in _tokens(term)}
        if original&words:expanded|=words
    return original,expanded

def _retrieval(records,question,case_id,limit):
    if not isinstance(question,str) or not 1<=len(question.strip())<=1000:raise ValueError("Enter a question of 1–1,000 characters.")
    question=_clean(question,1000);limit=_int(limit,"Retrieval results",1,30)
    original,expanded=_expanded(question)
    corpus=[];df=Counter()
    for r in records:
        content=r["text"]+" "+json.dumps(r["fields"],ensure_ascii=False)
        tokens=Counter(_tokens(content));corpus.append(tokens);df.update(tokens.keys())
    scored=[];N=max(1,len(records))
    denom=sum(log(1+(N+1)/(df[t]+1)) for t in original) or 1
    for i,r in enumerate(records):
        terms=corpus[i];exact=original&terms.keys();related=(expanded-original)&terms.keys()
        if not exact and not related:continue
        # Exact lexical terms and bilingual concept expansion. Cap repeated
        # terms; no latent semantic model, no claim of answer correctness.
        raw=sum(log(1+(N+1)/(df[t]+1))*min(1.4,1+.1*(terms[t]-1)) for t in exact)
        raw+=.45*sum(log(1+(N+1)/(df[t]+1))*min(1.25,1+.05*(terms[t]-1)) for t in related)
        score=round(min(100,100*raw/denom),3)
        if score<=0:continue
        scored.append((raw,r["citation"]["id"],score,r,sorted(exact),sorted(related)))
    scored.sort(key=lambda x:(-x[0],x[1]))
    matches=[]
    for raw,_,score,r,exact,related in scored[:limit]:
        excerpt=r["text"] or json.dumps(r["fields"],ensure_ascii=False)
        matches.append(dict(citation=r["citation"],citations=[r["citation"]],text=_clean(excerpt,1200),
          score=score,matched_terms=exact,expanded_terms=related,evidence_id=r["evidence_id"],locator=r["locator"],filename=r["filename"],
          reason="Literal query terms and/or curated bilingual term expansion; not semantic proof."))
    if matches:
        # Direct quote snippets only; do not infer a causal answer.
        quotes="\n".join(f"[{m['citation']['label']}] “{m['text']}”" for m in matches[:5])
        en="Extracts from matching case records (display redactions may be present; verify originals):\n"+quotes
        ar="مقتطفات من سجلات القضية المطابقة (قد توجد تنقيحات للعرض؛ تحقق من الأصل):\n"+quotes
        warnings=["Lexical matching is not a semantic or factual verification of the answer."]
    else:
        en="No matching evidence was found in the selected case. No factual answer is established."
        ar="لم يتم العثور على دليل مطابق في القضية المحددة، ولا توجد إجابة واقعية مثبتة."
        warnings=["Insufficient lexical evidence; no inference generated."]
    valid={r["citation"]["id"] for r in records}
    unsupported=sum(m["citation"]["id"] not in valid for m in matches)
    return dict(question=question,case_id=case_id,matches=matches,answer=dict(en=en,ar=ar),answer_en=en,answer_ar=ar,
       citations=[m["citation"] for m in matches],warnings=warnings,unsupported_claims=unsupported,
       method="Deterministic bilingual lexical and concept retrieval, extractive snippets only",
       limitations=["Structural citation verification only; not independent semantic or forensic accuracy.","No generative model used."])

def retrieve(evidence,question,case_id=None,limit=8):
    records,case_id=_records(evidence,case_id)
    return _retrieval(records,question,case_id,limit)

def _anomaly_result(method,field,event,value,baseline,score,threshold,reason):
    return dict(id=_sid("AN",method,event["id"],field),event_id=event["id"],method=method,field=field,value=value,
       baseline=round(baseline,6),score=round(score,6),threshold=threshold,reason=reason,
       reason_ar="قيمة رقمية مختلفة عن مجموعة السجلات المقارنة؛ تتطلب مراجعة بشرية ولا تثبت وقوع مخالفة.",
       status="requires_review",citation=event["citation"],citations=[event["citation"]],
       hypothesis="Statistical atypicality may reflect legitimate variation, data quality, sampling or an event requiring review.",
       limitation="Unsupervised cohort screening, not calibrated evidence of an incident or wrongdoing.")

def _anomalies(events,method,seed=42):
    if not isinstance(method,str) or method not in METHODS:raise ValueError("Unknown anomaly method.")
    cohorts=defaultdict(list)
    for e in events:
        for field,value in e["numeric"].items():cohorts[field].append((e,value))
    requested=["rule","statistical","isolation_forest","lof"] if method=="all" else [method]
    warnings=[];result=[];used=[];skipped=[]
    ml=_ml() if any(x in ("isolation_forest","lof") for x in requested) else None
    if ml is None:
        for m in requested:
            if m in ("isolation_forest","lof"):warnings.append(f"{m}: optional local scikit-learn unavailable; no result fabricated.");skipped.append(m)
        requested=[m for m in requested if m in ("rule","statistical")]
    fields=sorted(cohorts,key=lambda x:(-len(cohorts[x]),x))[:MAX_NUMERIC_FIELDS]
    if len(cohorts)>MAX_NUMERIC_FIELDS:warnings.append("Numeric field limit reached; only largest cohorts screened.")
    for mode in requested:
        ran=False
        for field in fields:
            rows=cohorts[field];values=[v for _,v in rows]
            if mode=="rule":
                if field not in RULE_THRESHOLDS:continue
            elif len(values)<(5 if mode=="statistical" else 8):continue
            center=median(values)
            if mode=="rule":
                ran=True;threshold=RULE_THRESHOLDS[field]
                # Fixed comparison baseline, declared a priori for the
                # synthetic benchmark units; no fitted data or labels.
                for e,x in rows:
                    if x>=threshold:
                        result.append(_anomaly_result(mode,field,e,x,threshold,x,threshold,
                          f"{field} met/exceeded fixed illustrative threshold {threshold:g}; this is a synthetic measurement rule, not an actual SLA or forensic finding."))
            elif mode=="statistical":
                ran=True
                mad=median(abs(x-center) for x in values)
                scale=1.4826*mad if mad>1e-9 else max(1.0,.1*abs(center))
                for e,x in rows:
                    score=abs(x-center)/scale
                    if score>3.5:
                        result.append(_anomaly_result(mode,field,e,x,center,score,3.5,
                          f"{field} differs from cohort median using robust median/MAD (fallback scale if zero MAD); cohort n={len(rows)}."))
            elif ml:
                _,np,IsolationForest,LocalOutlierFactor=ml
                # Per-field one-dimensional cohort; no label leakage. Bounded
                # contamination assumption, deterministic IF seed and single job.
                arr=np.asarray(values,dtype=float).reshape(-1,1)
                try:
                    if mode=="isolation_forest":
                        model=IsolationForest(n_estimators=80,contamination=.10,random_state=seed,n_jobs=1)
                        flags=model.fit_predict(arr);scores=-model.decision_function(arr)
                    else:
                        model=LocalOutlierFactor(n_neighbors=min(20,len(values)-1),contamination=.10,n_jobs=1)
                        flags=model.fit_predict(arr);scores=model.offset_-model.negative_outlier_factor_
                    ran=True
                    for (e,x),flag,score in zip(rows,flags,scores):
                        if flag==-1 and isfinite(float(score)):
                            result.append(_anomaly_result(mode,field,e,x,center,max(0,float(score)),0,
                              f"{mode} marked this numeric observation atypical; field-only cohort n={len(rows)}, assumed contamination 10%."))
                except (ValueError,RuntimeError,OverflowError,MemoryError):
                    warnings.append(f"{mode}: numeric cohort {field} could not be fitted; no estimate fabricated.")
                    continue
        if ran:used.append(mode)
        else:
            if mode=="rule":warnings.append("rule: no explicit supported duration-unit fields; no fixed-rule result fabricated.")
            else:warnings.append(f"{mode}: no numeric cohort had enough records (minimum {'5' if mode=='statistical' else '8'}).")
            skipped.append(mode)
    result.sort(key=lambda a:(a["method"],-a["score"],a["id"]))
    if len(result)>MAX_DISPLAY:warnings.append(f"Anomaly display truncated to first {MAX_DISPLAY} bounded results.")
    return result[:MAX_DISPLAY],used,skipped,warnings

def _graph(records,events):
    nodes={};edges={};truncated=False
    def node(kind,label,citation):
        nonlocal truncated
        ident=_sid("N",kind,label,citation["case_id"])
        if ident not in nodes:
            if len(nodes)>=1800:truncated=True;return None
            nodes[ident]=dict(id=ident,type=kind,label=label,citation=citation,citations=[citation])
        elif len(nodes[ident]["citations"])<3 and citation not in nodes[ident]["citations"]:nodes[ident]["citations"].append(citation)
        return ident
    def edge(a,b,kind,citation):
        nonlocal truncated
        if not a or not b:return
        ident=_sid("L",a,b,kind)
        if ident not in edges:
            if len(edges)>=4000:truncated=True;return
            edges[ident]=dict(id=ident,source=a,target=b,type=kind,label=kind.replace("_"," "),citation=citation,citations=[citation])
        elif len(edges[ident]["citations"])<3 and citation not in edges[ident]["citations"]:edges[ident]["citations"].append(citation)
    for r in records:
        c=r["citation"];ev=node("evidence",c["evidence_id"],c);doc=node("document",c["evidence_id"]+" · "+c["filename"],c)
        edge(ev,doc,"recorded_in",c)
    for e in events:
        c=e["citation"];v=node("event",e["id"]+" · "+e["action"],c);ev=node("evidence",c["evidence_id"],c)
        edge(ev,v,"contains_record",c)
        for kind in ("device","file","account","document"):
            if e.get(kind):
                n=node(kind,e[kind],c);edge(v,n,"explicit_record_field",c)
        if e["timestamp"]:
            n=node("timestamp",e["timestamp"],c);edge(v,n,"normalized_record_time",c)
        elif e["raw_timestamp"]:
            n=node("timestamp",e["raw_timestamp"]+" (unresolved time)",c);edge(v,n,"raw_record_time",c)
    return dict(nodes=list(nodes.values()),edges=list(edges.values()),truncated=truncated,
       limitation="Explicit parsed fields and record relationships only. Shared labels do not establish identity, control, causation or ownership.")


def _observations(records,events):
    facts=[];hypotheses=[];conflicts=[];missing_information=[];warnings=[]
    for r in records[:MAX_DISPLAY]:
        c=r["citation"]
        # A record is an observed artifact, not verification of alleged events.
        excerpt=_clean(r["text"] or json.dumps(r["fields"],ensure_ascii=False),450)
        en=f"Record contains this excerpt: “{excerpt}”" if excerpt else "Record has no extractable text."
        ar=f"يتضمن السجل هذا المقتطف: «{excerpt}»" if excerpt else "لا يحتوي السجل على نص قابل للاستخراج."
        facts.append(dict(id=_sid("F",c["case_id"],c["id"]),type="observed_record",status="observed",
          text=en,text_ar=ar,statement=en,statement_ar=ar,citation=c,citations=[c],
          limitation="Only record content observed; authenticity, authorship and alleged activity are not independently established."))
    if len(records)>MAX_DISPLAY:warnings.append(f"Observed fact display capped at {MAX_DISPLAY} records.")
    by_id=defaultdict(list)
    missing=defaultdict(list)
    for e in events:
        if e.get("record_event_id"):by_id[e["record_event_id"]].append(e)
        instants={v["normalized"] for v in e["timestamp_variants"] if v.get("normalized")}
        if e["timestamp"] and e["timezone_status"]!="assumed_timezone":instants.add(e["timestamp"])
        if len(instants)>1:
            c=e["citation"];msg="A parsed record contains multiple explicit timestamp fields with distinct UTC instants; field meanings require verification."
            conflicts.append(dict(id=_sid("CONFLICT",e["id"],"fields"),type="timestamp_fields",status="requires_review",
                text=msg,statement=msg,text_ar="يتضمن السجل حقول وقت صريحة متعددة بأوقات مختلفة؛ يجب التحقق من معانيها.",
                values=sorted(instants),citation=c,citations=[c],alternative="Different lifecycle timestamps or inconsistent recording; a discrepancy does not establish error or intent."))
            hypotheses.append(dict(id=_sid("H",e["id"],"fields"),type="timestamp_explanation",status="hypothesis",
                 text="The explicit timestamp fields could represent separate lifecycle stages or inconsistent time recording.",
                 text_ar="قد تمثل حقول الوقت مراحل مختلفة أو تسجيلا زمنيا غير متسق.",
                 alternatives=["Distinct lifecycle stages","Inconsistent recording"],citations=[c],required_review="Verify each source field definition."))
        if e["timezone_warning"]:missing[e["timezone_status"]].append(e)
    for ref,group in by_id.items():
        instants={e["timestamp"] for e in group if e["timestamp"] is not None and e["timezone_status"]!="assumed_timezone"}
        if len(instants)>1:
            cites=[e["citation"] for e in group if e["timestamp"] in instants][:20]
            en=f"Records sharing explicit event identifier '{ref}' report {len(instants)} distinct UTC instants."
            ar=f"تحتوي سجلات ذات معرف حدث صريح «{ref}» على {len(instants)} أوقات مختلفة بتوقيت UTC."
            conflicts.append(dict(id=_sid("CONFLICT",ref,*sorted(instants)),type="timestamp_conflict",event_ref=ref,status="requires_review",
              text=en,text_ar=ar,statement=en,values=sorted(instants),citations=cites,citation=cites[0],
              alternative="Different lifecycle stages, duplication, clock difference or formatting error are possible; no cause established."))
            hypotheses.append(dict(id=_sid("H",ref,"time"),type="timestamp_explanation",status="hypothesis",
              text="The timestamp discrepancy could reflect different lifecycle stages, duplicated records, clock variation or inconsistent recording. None is established.",
              text_ar="قد يكون اختلاف الوقت ناتجا عن مراحل مختلفة للحدث أو تكرار السجلات أو اختلاف الساعة؛ لا يوجد سبب مثبت.",
              alternatives=["Distinct event stages","Duplicate or inconsistent record","Clock or formatting variation"],citations=cites,
              required_review="Verify source time settings and event identifier provenance."))
        elif len(group)>1 and any(e["timestamp"] is None or e["timezone_status"]=="assumed_timezone" for e in group):
            missing["comparison_unresolved"].extend(group)
    labels={
      "missing":("Missing timestamp","وقت الحدث مفقود"),
      "unknown_timezone":("Timezone unknown; UTC ordering not established","المنطقة الزمنية غير معروفة ولا يمكن إثبات التسلسل بتوقيت UTC"),
      "invalid":("Ambiguous or unsupported timestamp","وقت مبهم أو غير مدعوم"),
      "date_only":("Date without observed time of day","تاريخ دون وقت محدد"),
      "assumed_timezone":("User-selected timezone assumption needs verification","افتراض المنطقة الزمنية المحددة يحتاج إلى تحقق"),
      "comparison_unresolved":("Shared event identifier with unresolved time comparison","معرف حدث مشترك مع مقارنة زمنية غير محسومة"),
    }
    for kind,group in sorted(missing.items()):
        # Deduplicate repeated records within an unresolved group.
        unique={e["id"]:e for e in group};group=list(unique.values())
        en,ar=labels.get(kind,("Unresolved timestamp","وقت غير محسوم"))
        cites=[e["citation"] for e in group][:20];msg=f"{en}: {len(group)} record(s)."
        missing_information.append(dict(id=_sid("MISS",kind),type=kind,text=msg,text_ar=f"{ar}: {len(group)} سجل.",count=len(group),citations=cites,
          status="missing_or_uncertain",required_review="Verify source timestamps/timezone before ordering or correlating."))
        warnings.append(msg)
    if records and not events:
        missing_information.append(dict(id="MISS-structured-fields",type="no_structured_events",
            text="No recognized structured action, timestamp or numeric field; content remains available for extractive retrieval.",
            text_ar="لم يتم العثور على حقول أحداث منظمة؛ يبقى المحتوى متاحا للاسترجاع الاستخراجي.",
            count=len(records),citations=[r["citation"] for r in records[:20]],status="missing_or_uncertain"))
    return facts,hypotheses,conflicts,missing_information,warnings

def analyze(evidence,case_id=None,question="",timezone=None,method="statistical"):
    records,case_id=_records(evidence,case_id);assumed=_timezone(timezone)
    if not isinstance(question,str) or len(question)>1000:raise ValueError("Question must be text up to 1,000 characters.")
    events=[e for r in records if (e:=_event(r,assumed)) is not None]
    # Sort resolved UTC timestamps. Unresolved raw times remain in source order.
    timeline=sorted(events,key=lambda e:(e["timestamp"] is None,e["timestamp"] or ""))
    facts,hypotheses,conflicts,missing_information,warnings=_observations(records,events)
    anomalies,used,skipped,anomaly_warnings=_anomalies(events,method);warnings.extend(anomaly_warnings)
    for a in anomalies[:MAX_DISPLAY]:
        hypotheses.append(dict(id=_sid("H",a["id"]),type="numeric_atypicality",status="hypothesis",
          text=a["hypothesis"],text_ar=a["reason_ar"],citations=a["citations"],anomaly_id=a["id"],
          alternatives=["Legitimate variation","Data quality or sampling difference","Event requiring review"],
          required_review="Inspect original evidence and cohort assumptions; no automatic conclusion."))
    graph=_graph(records,events)
    if graph["truncated"]:warnings.append("Graph display cap reached; no inferred links were added.")
    if len(events)>MAX_DISPLAY:warnings.append(f"Event/timeline display capped at {MAX_DISPLAY} records; analysis used all {len(events)} extracted events.")
    if not records:warnings.append("No parsed evidence records in this case.")
    known=sum(e["timestamp"] is not None for e in events);unresolved=len(events)-known
    en=(f"Observed {len(records)} case evidence records; extracted {len(events)} structured event records. "
        f"{known} have normalized UTC timestamps and {unresolved} remain unresolved. "
        f"{len(conflicts)} shared-identifier timestamp discrepancies and {len(anomalies)} numeric screening findings require review. "
        "These are observations of recorded content and hypotheses, not established incidents, actors or causes.")
    ar=(f"تمت ملاحظة {len(records)} سجلا من أدلة القضية واستخراج {len(events)} سجل حدث منظم. "
        f"تم توحيد {known} توقيتا بتوقيت UTC وبقي {unresolved} دون حسم. "
        f"تتطلب {len(conflicts)} اختلافات زمنية لمعرفات مشتركة و{len(anomalies)} نتائج فحص رقمي مراجعة بشرية. "
        "هذه ملاحظات لمحتوى مسجل وافتراضات وليست إثباتا لحادث أو فاعل أو سبب.")
    valid={r["citation"]["id"] for r in records}
    # The structural verification count measures only locator validity, not
    # interpretation correctness or actual evidence authenticity.
    claims=facts+hypotheses+conflicts+anomalies
    unsupported=sum(not x.get("citations") or any(c["id"] not in valid for c in x["citations"]) for x in claims)
    metrics=dict(records=len(records),evidence_count=len({r["evidence_id"] for r in records}),events=len(events),
      facts=len(facts),hypotheses=len(hypotheses),conflicts=len(conflicts),missing_information=len(missing_information),
      warnings=len(warnings),anomalies=len(anomalies),normalized_timestamps=known,unresolved_timestamps=unresolved,
      graph_nodes=len(graph["nodes"]),graph_edges=len(graph["edges"]),unsupported_claims=unsupported,
      anomaly_methods_used=used,anomaly_methods_skipped=skipped)
    result=dict(case_id=case_id,method=method,methods_used=used,methods_skipped=skipped,
      model="Deterministic extractive analysis; no language-model inference",ai_enabled=False,engine_version=VERSION,
      events=events[:MAX_DISPLAY],timeline=timeline[:MAX_DISPLAY],facts=facts,hypotheses=hypotheses[:MAX_DISPLAY],
      conflicts=conflicts[:MAX_DISPLAY],missing_information=missing_information,warnings=warnings,anomalies=anomalies,
      graph=graph,citations=[r["citation"] for r in records[:MAX_DISPLAY]],summary=dict(en=en,ar=ar),
      executive=dict(en=en,ar=ar),summary_citations=[r["citation"] for r in records[:10]],
      assumptions=["Case records supplied by the local vault; no network, generative AI or operational action.",
       "Observed facts are statements about artifact content, not forensic findings of authenticity, identity, intent or causation.",
       "UTC normalization requires a recorded offset/timezone or explicit user assumption. Unknown timestamps remain unresolved.",
       "Numeric cohorts use the same explicit field name; heterogeneous populations may produce false alarms. The fixed rule is an illustrative synthetic duration threshold, not a real SLA. Findings are review prompts.",
       "Graph links denote explicit fields in records, not ownership or real-world relationships.",
       "Displayed excerpts are bounded and common credential/email patterns redacted; original evidence remains unchanged in vault.",
       "Structural citation validation does not establish semantic correctness or admissibility."],
      metrics=metrics,unsupported_claims=unsupported)
    if question.strip():
        result["retrieval"]=_retrieval(records,question,case_id,8)
    return result

analyse=analyze

def synthetic_dataset(seed=42,count=80):
    """Fictional benchmark records and separated labelled numeric/retrieval truth."""
    seed=_int(seed,"Seed",0,2**32-1);count=_int(count,"Record count",10,500)
    rng=Random(seed);origin=datetime(2027,1,3,9,0,tzinfo=tz(timedelta(hours=3)))
    records=[];truth={};queries=[]
    for i in range(count):
        # Labels overlap: some labelled positives resemble the baseline,
        # and some nominal records contain substantial benign variation.
        label=int(rng.random()<.15)
        value=max(1,round(rng.gauss(100,18)+(rng.uniform(18,145) if label else (rng.uniform(30,110) if rng.random()<.09 else 0)),2))
        marker=f"zxref{i+1:05d}";c=f"SYN-EVID-0001:record:{i+1}"
        truth[c]=label
        f=dict(timestamp=(origin+timedelta(minutes=i*3)).isoformat(),event_id=f"FIC-{i+1:04d}",
          action=rng.choice(("file review","document check","routine record","service event")),
          device=f"fictional-device-{rng.randrange(4)+1}",file=f"fictional-{marker}.txt",
          account=f"fictional-account-{rng.randrange(5)+1}",duration_ms=value,reference=marker)
        records.append(dict(evidence_id="SYN-EVID-0001",locator=dict(type="record",index=i+1),filename="fictional_benchmark.json",
           fields=f,text=f"Fictional record {marker}: {f['action']}; duration {value} ms; file {f['file']}.",case_id="synthetic-benchmark"))
        if i<min(12,count) or i%max(1,count//10)==0:
            question=f"Find file record {marker}" if i%2==0 else f"ابحث عن ملف {marker}"
            queries.append(dict(question=question,relevant=[c]))
    return dict(seed=seed,count=count,records=records,truth=truth,queries=queries,
      assumption="Fictional overlapping numeric patterns and unique lexical references; not a real forensic dataset.")

def _pct(n,d):return round(100*n/d,3) if d else None

def benchmark(seed=42,count=80):
    with BENCH_LOCK:return _benchmark(seed,count)

def _benchmark(seed,count):
    ds=synthetic_dataset(seed,count);records=ds["records"];truth=ds["truth"]
    caps=capabilities();methods=["rule","statistical"]+(["isolation_forest","lof"] if caps["isolation_forest"] else [])
    strategies=[]
    for method in methods:
        owned=not tracemalloc.is_tracing()
        if owned:tracemalloc.start()
        else:tracemalloc.reset_peak()
        baseline=tracemalloc.get_traced_memory()[0];started=perf_counter()
        try:
            out=analyze(records,"synthetic-benchmark",method=method)
            elapsed=(perf_counter()-started)*1000;_,peak=tracemalloc.get_traced_memory()
        finally:
            if owned:tracemalloc.stop()
        if method not in out["methods_used"]:
            strategies.append(dict(method=method,mode=method,status="not_evaluated",accuracy=None,precision=None,recall=None,
               false_positives=None,fpr=None,runtime_ms=round(elapsed,3),peak_memory_kb=round(max(0,peak-baseline)/1024,3),
               confusion_matrix=None,flagged=None,unsupported_claims=out["unsupported_claims"],methods_used=out["methods_used"],
               reason="No successful eligible numeric cohort; no performance estimate fabricated."))
            del out
            continue
        predicted={a["citation"]["id"] for a in out["anomalies"] if a["method"]==method}
        tp=sum(v==1 and k in predicted for k,v in truth.items());tn=sum(v==0 and k not in predicted for k,v in truth.items())
        fp=sum(v==0 and k in predicted for k,v in truth.items());fn=sum(v==1 and k not in predicted for k,v in truth.items())
        strategies.append(dict(method=method,mode=method,status="evaluated",accuracy=_pct(tp+tn,len(truth)),precision=_pct(tp,tp+fp),recall=_pct(tp,tp+fn),
           false_positives=fp,fpr=_pct(fp,fp+tn),runtime_ms=round(elapsed,3),peak_memory_kb=round(max(0,peak-baseline)/1024,3),
           confusion_matrix=dict(tp=tp,tn=tn,fp=fp,fn=fn),flagged=len(predicted),unsupported_claims=out["unsupported_claims"],
           methods_used=out["methods_used"]))
        del out
    k=5;retrieval_rows=[];unsupported=0
    started=perf_counter()
    for q in ds["queries"]:
        r=retrieve(records,q["question"],"synthetic-benchmark",k)
        returned=[m["citation"]["id"] for m in r["matches"]]
        relevant=set(q["relevant"]);hit=set(returned)&relevant
        rank=next((i+1 for i,x in enumerate(returned) if x in relevant),None)
        retrieval_rows.append(dict(question=q["question"],relevant=q["relevant"],retrieved=returned,
          recall_at_k=len(hit)/len(relevant),reciprocal_rank=1/rank if rank else 0))
        unsupported+=r["unsupported_claims"]
    elapsed=(perf_counter()-started)*1000
    abstain=retrieve(records,"zznoexistentopaquephrase", "synthetic-benchmark",k)
    quality=dict(queries=len(retrieval_rows),k=k,recall_at_k=round(100*mean(r["recall_at_k"] for r in retrieval_rows),3),
      mrr=round(mean(r["reciprocal_rank"] for r in retrieval_rows),6),unsupported_claims=unsupported,
      abstention_verified=not abstain["matches"],runtime_ms=round(elapsed,3),rows=retrieval_rows,
      limitation="Labels are explicit unique lexical references in synthetic records; not a general semantic retrieval benchmark.")
    return dict(seed=ds["seed"],count=ds["count"],strategies=strategies,results=strategies,
      retrieval=quality,retrieval_quality=quality,unsupported_claims=unsupported+sum(s["unsupported_claims"] for s in strategies),
      class_balance=dict(positive=sum(truth.values()),negative=len(truth)-sum(truth.values())),ai_enabled=False,engine_version=VERSION,
      methods_available=caps["methods"],methodology="Ground-truth labels evaluated after analysis; no label used by predictor. Same fictional numeric records used for all available methods.",
      limitations=["Synthetic corpus, overlapping assumed patterns and uncalibrated scores: no real forensic effectiveness established.",
       "Retrieval queries exploit known fictional lexical reference terms; measure Recall@5 and reciprocal rank, not independent semantic reasoning.",
       "Unsupported claims count checks structural citation references only; not actual meaning, factual truth or expert correctness.",
       "Runtime from perf_counter; peak memory from tracemalloc incremental Python allocations, not GPU or whole-process RSS.",
       "Methods unavailable or insufficient cohorts are reported without invented estimates."])

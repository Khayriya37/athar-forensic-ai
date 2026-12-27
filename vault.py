"""ATHAR local evidence vault. No filesystem evidence reads; import bytes only.

SQLite original BLOBs and parsed derivative records are immutable by this app,
with SQLite update/delete triggers. A local SHA-256 custody hash chain is
tamper-evident, not tamper-proof; there is no external timestamp, signature or
claim of legal admissibility. No instructions contained in evidence are executed.
"""
from __future__ import annotations
import csv
import hashlib
import io
import json
import re
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import PureWindowsPath
from uuid import uuid4

MAX_BYTES=5*1024*1024
MAX_RECORDS=10000
MAX_TEXT=16000
ALLOWED_SUFFIXES={".csv",".json",".txt",".log",".pdf"}
STATUSES={"open","active","under_review","closed","archived"}
PRIORITIES={"low","medium","high","critical"}
FINDING_STATUSES={"unreviewed","confirmed","dismissed"}
ZERO_HASH="0"*64

def _now():return datetime.now(timezone.utc).isoformat(timespec="milliseconds")
def _id():return str(uuid4())
def _sha(data):return hashlib.sha256(data).hexdigest()
def _json(x):return json.dumps(x,ensure_ascii=False,sort_keys=True,separators=(",",":"),allow_nan=False)
def _text(x,label,maxlen=8000,required=True):
    if not isinstance(x,str) or len(x)>maxlen or ("\x00" in x) or (required and not x.strip()):
        raise ValueError(f"{label} must be text {'of 1–' if required else 'up to '}{maxlen} characters.")
    return x.strip()
def _flag(x,label):
    if type(x) is not bool:raise ValueError(f"{label} must be true or false.")
    return x
def _choice(x,options,label):
    if not isinstance(x,str) or x not in options:raise ValueError(f"Unknown {label}.")
    return x

def _filename(name):
    if not isinstance(name,str) or name!=name.strip():raise ValueError("Use an unambiguous evidence basename.")
    name=_text(name,"Evidence filename",180)
    # Basenames only; deny paths, alternate streams, reserved device names,
    # ambiguous trailing characters, controls, and non-listed extensions.
    if name in (".","..") or re.search(r'[\x00-\x1f<>:"/\\|?*]',name) or name.endswith((" ",".")):
        raise ValueError("Use a safe evidence basename, not a path.")
    p=PureWindowsPath(name)
    if p.name!=name or p.is_reserved():
        raise ValueError("Reserved or invalid evidence filename.")
    suffix=p.suffix.lower()
    if suffix not in ALLOWED_SUFFIXES:raise ValueError("Only CSV, JSON, TXT, LOG and PDF are accepted.")
    return name,suffix

def _decode(data):
    if data.startswith((b"\xff\xfe",b"\xfe\xff")):return data.decode("utf-16")
    return data.decode("utf-8-sig")

def _bounded_value(value):
    """Derivative record fields are JSON-safe and size-bounded."""
    try:s=_json(value)
    except (ValueError,TypeError,RecursionError):return "[unsupported derivative value]"
    return value if len(s)<=MAX_TEXT else s[:MAX_TEXT]+" [derivative value truncated]"

def _parse(suffix,data):
    """Result=(records,parse_status,parse_note); originals always remain intact."""
    rows=[];partial=False
    def add(kind,index,text,fields=None):
        nonlocal partial
        if len(rows)>=MAX_RECORDS:
            partial=True;return False
        if len(text)>MAX_TEXT:
            text=text[:MAX_TEXT]+" [derivative text truncated]";partial=True
        fields=fields or {}
        safe={}
        for k,v in list(fields.items())[:128]:
            if len(str(k))>180 or len(_json(v))>MAX_TEXT:partial=True
            safe[str(k)[:180]]=_bounded_value(v)
        if len(fields)>128:partial=True
        rows.append({"locator":{"type":kind,"index":index},"text":text,"fields":safe})
        return True
    if suffix==".pdf":
        if not data.startswith(b"%PDF"):
            return [],"not_parsed","PDF suffix supplied, but payload does not have a PDF header."
        try:
            from pypdf import PdfReader
        except ImportError:
            return [],"not_parsed","Suitable optional PDF text library (pypdf) is not installed; original BLOB and hash preserved. No OCR attempted."
        try:
            reader=PdfReader(io.BytesIO(data),strict=False)
            if reader.is_encrypted:return [],"not_parsed","PDF is encrypted; no password or decryption attempted."
            for i,page in enumerate(reader.pages,1):
                if not add("page",i,page.extract_text() or "",{}):break
            note="PDF text extraction only, no OCR, attachments, macros or linked content."
        except Exception:
            return [],"not_parsed","PDF text extraction failed safely; original BLOB and hash preserved."
    else:
        try:text=_decode(data)
        except UnicodeError:return [],"not_parsed","Text decoding failed (UTF-8 or BOM UTF-16 only); original bytes preserved."
        if "\x00" in text:return [],"not_parsed","Decoded text contains NUL bytes; treated as unparsed binary evidence."
        try:
            if suffix==".csv":
                reader=csv.reader(io.StringIO(text,newline=""),strict=True)
                header=next(reader,None)
                if header is None:return [],"parsed","Empty CSV; no records."
                names=[];seen=set()
                for i,col in enumerate(header,1):
                    base=col.strip() or f"column_{i}"
                    name=base;counter=2
                    while name in seen:name=f"{base}_{counter}";counter+=1
                    names.append(name);seen.add(name)
                for i,record in enumerate(reader,1):
                    fields={names[j] if j<len(names) else f"extra_column_{j+1}":v for j,v in enumerate(record)}
                    if not add("record",i,_json(fields),fields):break
                note="CSV locators are one-based logical data rows, excluding the header; quoted multiline fields remain one logical row."
            elif suffix==".json":
                def no_constants(x):raise ValueError("Nonstandard JSON number.")
                parsed=json.loads(text,parse_constant=no_constants)
                if isinstance(parsed,list):items=parsed
                elif isinstance(parsed,dict):
                    items=next((parsed[k] for k in ("records","events","logs","entries") if isinstance(parsed.get(k),list)),[parsed])
                else:items=[parsed]
                for i,item in enumerate(items,1):
                    fields=item if isinstance(item,dict) else {"value":item}
                    if not add("record",i,_json(item),fields):break
                note="JSON locators are one-based records in the top-level array or recognized records/events/logs/entries array; other JSON values are one record."
            else:
                for i,line in enumerate(text.splitlines(),1):
                    if not add("line",i,line,{}):break
                note="TXT/LOG locators are one-based decoded physical lines; no instructions interpreted."
        except (ValueError,csv.Error,RecursionError,OverflowError):
            return [],"not_parsed","Derivative parsing failed safely; original BLOB and SHA-256 preserved."
    if partial:
        note+=" Derivative records or fields truncated to documented caps; consult original evidence for complete bytes."
    return rows,"partial" if partial else "parsed",note

SCHEMA="""
PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS cases (
 id TEXT PRIMARY KEY, title TEXT NOT NULL, description TEXT NOT NULL,
 priority TEXT NOT NULL, status TEXT NOT NULL, synthetic INTEGER NOT NULL,
 created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS evidence (
 id TEXT PRIMARY KEY, case_id TEXT NOT NULL REFERENCES cases(id), filename TEXT NOT NULL,
 source TEXT NOT NULL, original BLOB NOT NULL, size INTEGER NOT NULL, sha256 TEXT NOT NULL,
 synthetic INTEGER NOT NULL, authorized INTEGER NOT NULL, imported_at TEXT NOT NULL,
 parse_status TEXT NOT NULL, parse_note TEXT NOT NULL, records_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS evidence_case_idx ON evidence(case_id,imported_at);
CREATE TABLE IF NOT EXISTS notes (
 id TEXT PRIMARY KEY, case_id TEXT NOT NULL REFERENCES cases(id),
 text TEXT NOT NULL, created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS annotations (
 id TEXT PRIMARY KEY, case_id TEXT NOT NULL REFERENCES cases(id),
 evidence_id TEXT NOT NULL REFERENCES evidence(id), locator_json TEXT NOT NULL,
 text TEXT NOT NULL, created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS findings (
 case_id TEXT NOT NULL REFERENCES cases(id), key TEXT NOT NULL,
 status TEXT NOT NULL, note TEXT NOT NULL, updated_at TEXT NOT NULL, PRIMARY KEY(case_id,key)
);
CREATE TABLE IF NOT EXISTS custody (
 case_id TEXT NOT NULL REFERENCES cases(id), seq INTEGER NOT NULL,
 timestamp TEXT NOT NULL, action TEXT NOT NULL, evidence_id TEXT,
 actor TEXT NOT NULL, detail_json TEXT NOT NULL, previous_hash TEXT NOT NULL,
 hash TEXT NOT NULL, PRIMARY KEY(case_id,seq)
);
CREATE TRIGGER IF NOT EXISTS evidence_no_update BEFORE UPDATE ON evidence BEGIN
 SELECT RAISE(ABORT,'Original evidence and derivatives are immutable by ATHAR');
END;
CREATE TRIGGER IF NOT EXISTS evidence_no_delete BEFORE DELETE ON evidence BEGIN
 SELECT RAISE(ABORT,'Original evidence cannot be deleted by ATHAR');
END;
CREATE TRIGGER IF NOT EXISTS custody_no_update BEFORE UPDATE ON custody BEGIN
 SELECT RAISE(ABORT,'Custody entries are append-only by ATHAR');
END;
CREATE TRIGGER IF NOT EXISTS custody_no_delete BEFORE DELETE ON custody BEGIN
 SELECT RAISE(ABORT,'Custody entries cannot be deleted by ATHAR');
END;
CREATE TRIGGER IF NOT EXISTS case_no_delete BEFORE DELETE ON cases BEGIN
 SELECT RAISE(ABORT,'Archive instead of deleting a case');
END;
"""

class Vault:
    """Case-isolated SQLite vault; all writes transactionally append custody events."""
    def __init__(self,path=":memory:"):
        self.path=path
        self.lock=threading.RLock()
        self.db=sqlite3.connect(path,check_same_thread=False,timeout=10)
        self.db.row_factory=sqlite3.Row
        self.db.executescript(SCHEMA)
        self.db.commit()
    def close(self):
        with self.lock:self.db.close()
    def _case(self,case_id):
        r=self.db.execute("SELECT * FROM cases WHERE id=?",(case_id,)).fetchone()
        if r is None:raise ValueError("Case not found.")
        return r
    def _writable(self,case_id):
        if self._case(case_id)["status"]=="archived":raise ValueError("Case is archived; reopen it explicitly before changes.")
    def _case_dict(self,r):
        o=dict(r);o["synthetic"]=bool(o["synthetic"]);o["archived"]=o["status"]=="archived"
        o["case_id"]=o["id"]
        o["evidence_count"]=self.db.execute("SELECT COUNT(*) FROM evidence WHERE case_id=?",(o["id"],)).fetchone()[0]
        return o
    def _append(self,case_id,action,detail=None,evidence_id=None,actor="local_app"):
        prev=self.db.execute("SELECT seq,hash FROM custody WHERE case_id=? ORDER BY seq DESC LIMIT 1",(case_id,)).fetchone()
        seq=1 if prev is None else prev["seq"]+1
        payload={"case_id":case_id,"seq":seq,"timestamp":_now(),"action":action,"evidence_id":evidence_id,
                 "actor":actor,"detail":detail or {},"previous_hash":ZERO_HASH if prev is None else prev["hash"]}
        digest=_sha(_json(payload).encode("utf-8"))
        self.db.execute("INSERT INTO custody VALUES(?,?,?,?,?,?,?,?,?)",(case_id,seq,payload["timestamp"],action,evidence_id,actor,_json(payload["detail"]),payload["previous_hash"],digest))
        return {**payload,"hash":digest}
    def create_case(self,title,description="",priority="medium",status="open",synthetic=False):
        title=_text(title,"Title",180);description=_text(description,"Description",8000,False)
        priority=_choice(priority,PRIORITIES,"priority");status=_choice(status,STATUSES-{"archived"},"status");synthetic=_flag(synthetic,"Synthetic")
        case_id=_id();now=_now()
        with self.lock,self.db:
            self.db.execute("INSERT INTO cases VALUES(?,?,?,?,?,?,?,?)",(case_id,title,description,priority,status,int(synthetic),now,now))
            self._append(case_id,"case_created",{"title":title,"status":status,"priority":priority,"synthetic":synthetic})
            return self._case_dict(self._case(case_id))
    def get_case(self,case_id):
        with self.lock:
            result=self._case_dict(self._case(case_id))
            result["notes"]=self.list_notes(case_id)
            result["evidence"]=self.list_evidence(case_id)
            result["findings"]=self.list_findings(case_id)
            result["annotations"]=self.list_annotations(case_id)
            return result
    def list_cases(self,query="",include_archived=False):
        query=_text(query,"Search",200,False).casefold()
        _flag(include_archived,"Include archived")
        with self.lock:
            rows=self.db.execute("SELECT * FROM cases ORDER BY updated_at DESC,id").fetchall()
            out=[]
            for row in rows:
                if not include_archived and row["status"]=="archived":continue
                if query and query not in " ".join(str(row[k]) for k in ("title","description","priority","status")).casefold():
                    if not any(query in r[0].casefold() for r in self.db.execute("SELECT text FROM notes WHERE case_id=?",(row["id"],))):
                        continue
                out.append(self._case_dict(row))
            return out
    def update_case(self,case_id,**changes):
        allowed={"title","description","priority","status"}
        if not changes or set(changes)-allowed:raise ValueError("Choose case fields to edit.")
        values={}
        for k,v in changes.items():
            if k in ("title","description"):values[k]=_text(v,k,180 if k=="title" else 8000,k=="title")
            elif k=="priority":values[k]=_choice(v,PRIORITIES,"priority")
            else:values[k]=_choice(v,STATUSES,"status")
        with self.lock,self.db:
            old=self._case(case_id)
            if old["status"]=="archived" and values.get("status") in (None,"archived"):raise ValueError("Archived case must be reopened explicitly.")
            delta={k:{"before":old[k],"after":v} for k,v in values.items() if old[k]!=v}
            if delta:
                self.db.execute("UPDATE cases SET "+",".join(k+"=?" for k in values)+",updated_at=? WHERE id=?",(*values.values(),_now(),case_id))
                self._append(case_id,"case_updated",delta)
            return self._case_dict(self._case(case_id))
    def archive_case(self,case_id):
        with self.lock:
            if self._case(case_id)["status"]=="archived":return self._case_dict(self._case(case_id))
            return self.update_case(case_id,status="archived")
    def add_note(self,case_id,text):
        text=_text(text,"Note",12000);nid=_id();now=_now()
        with self.lock,self.db:
            self._writable(case_id)
            self.db.execute("INSERT INTO notes VALUES(?,?,?,?)",(nid,case_id,text,now))
            self._append(case_id,"note_added",{"note_id":nid,"note_sha256":_sha(text.encode("utf-8"))})
            self.db.execute("UPDATE cases SET updated_at=? WHERE id=?",(now,case_id))
            return {"id":nid,"case_id":case_id,"text":text,"created_at":now}
    def list_notes(self,case_id):
        with self.lock:
            self._case(case_id)
            return [dict(r) for r in self.db.execute("SELECT * FROM notes WHERE case_id=? ORDER BY created_at,id",(case_id,))]
    def _evidence(self,case_id,evidence_id):
        self._case(case_id)
        r=self.db.execute("SELECT * FROM evidence WHERE case_id=? AND id=?",(case_id,evidence_id)).fetchone()
        if r is None:raise ValueError("Evidence not found in this case.")
        return r
    def _metadata(self,r):
        out={k:r[k] for k in ("id","case_id","filename","source","size","sha256","imported_at","parse_status","parse_note")}
        out.update(evidence_id=r["id"],hash=r["sha256"],original_size=r["size"],
                   synthetic=bool(r["synthetic"]),authorized=bool(r["authorized"]),record_count=len(json.loads(r["records_json"])))
        return out
    def import_evidence(self,case_id,filename,data,source="User supplied",synthetic=False,authorized=False):
        """Caller supplies in-memory selected bytes, never a pathname or URL.
        Explicit synthetic/authorised non-government provenance is required.
        No claim is made about legal collection, source authenticity or consent.
        """
        name,suffix=_filename(filename)
        source=_text(source,"Source",300)
        synthetic=_flag(synthetic,"Synthetic");authorized=_flag(authorized,"Authorized")
        if not synthetic and not authorized:raise ValueError("Confirm synthetic or authorised non-government source before import.")
        if not isinstance(data,(bytes,bytearray,memoryview)):raise ValueError("Evidence must be selected bytes, not a path.")
        data=bytes(data)
        if len(data)>MAX_BYTES:raise ValueError("Evidence limit is 5 MiB per file.")
        if not data:raise ValueError("Evidence bytes cannot be empty.")
        with self.lock:
            self._writable(case_id)
            if self._case(case_id)["synthetic"] and not synthetic:raise ValueError("Synthetic case accepts only explicitly synthetic evidence.")
            rows,status,note=_parse(suffix,data)
            eid=_id();now=_now();digest=_sha(data)
            enriched=[{**r,"evidence_id":eid,"filename":name} for r in rows]
            with self.db:
                self.db.execute("INSERT INTO evidence VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (eid,case_id,name,source,sqlite3.Binary(data),len(data),digest,int(synthetic),int(authorized),now,status,note,_json(enriched)))
                self._append(case_id,"evidence_imported",{"filename":name,"size":len(data),"sha256":digest,
                    "source":source,"synthetic":synthetic,"authorized":authorized,"parse_status":status,
                    "record_count":len(rows),"derivative_records_sha256":_sha(_json(enriched).encode("utf-8"))},eid)
                self.db.execute("UPDATE cases SET updated_at=? WHERE id=?",(now,case_id))
                return self._metadata(self._evidence(case_id,eid))
    def list_evidence(self,case_id):
        with self.lock:
            self._case(case_id)
            # No BLOB selected when listing metadata.
            return [self._metadata(r) for r in self.db.execute(
                "SELECT id,case_id,filename,source,size,sha256,synthetic,authorized,imported_at,parse_status,parse_note,records_json FROM evidence WHERE case_id=? ORDER BY imported_at,id",(case_id,))]
    def get_evidence(self,case_id,evidence_id):
        with self.lock:
            r=self.db.execute("SELECT id,case_id,filename,source,size,sha256,synthetic,authorized,imported_at,parse_status,parse_note,records_json FROM evidence WHERE case_id=? AND id=?",(case_id,evidence_id)).fetchone()
            if not r:raise ValueError("Evidence not found in this case.")
            return {**self._metadata(r),"records":json.loads(r["records_json"])}
    def records(self,case_id):
        """Read-only list of normalized derivative records for this case only."""
        with self.lock:
            self._case(case_id)
            out=[]
            for r in self.db.execute("SELECT records_json FROM evidence WHERE case_id=? ORDER BY imported_at,id",(case_id,)):
                out.extend(json.loads(r["records_json"]))
            return out
    def verify_evidence(self,case_id,evidence_id):
        """Hash original BLOB and compare captured digest and size; log check.
        Changes only custody, not the evidence. Archived evidence stays verifiable.
        """
        with self.lock,self.db:
            r=self._evidence(case_id,evidence_id)
            data=bytes(r["original"]);actual=_sha(data)
            hmatch=(actual==r["sha256"]);smatch=(len(data)==r["size"])
            match=hmatch and smatch
            derivative_hash=_sha(r["records_json"].encode("utf-8"))
            ref=self.db.execute("SELECT detail_json FROM custody WHERE case_id=? AND evidence_id=? AND action='evidence_imported' ORDER BY seq LIMIT 1",(case_id,evidence_id)).fetchone()
            expected_derivative=json.loads(ref["detail_json"]).get("derivative_records_sha256") if ref else None
            derivative_match=derivative_hash==expected_derivative if expected_derivative is not None else None
            result={"evidence_id":evidence_id,"case_id":case_id,"filename":r["filename"],"algorithm":"SHA-256",
                    "status":"verified" if match else "mismatch","match":match,"ok":match,"hash_match":hmatch,
                    "size_match":smatch,"expected_hash":r["sha256"],"actual_hash":actual,"hash":actual,
                    "expected_size":r["size"],"actual_size":len(data),"derivative_hash":derivative_hash,
                    "expected_derivative_hash":expected_derivative,"derivative_match":derivative_match,"verified_at":_now(),
                    "limitation":"Hash agreement demonstrates byte consistency against captured local metadata, not authenticity or legal admissibility."}
            self._append(case_id,"evidence_verified",result,evidence_id)
            return result
    def custody(self,case_id):
        with self.lock:
            self._case(case_id)
            rows=[]
            for r in self.db.execute("SELECT * FROM custody WHERE case_id=? ORDER BY seq",(case_id,)):
                d=dict(r);d["detail"]=json.loads(d.pop("detail_json"));rows.append(d)
            return rows
    def activity(self,case_id):
        return self.custody(case_id)
    def verify_custody(self,case_id):
        """Read-only chain continuity and recomputation, no external anchor."""
        with self.lock:
            self._case(case_id)
            rows=self.db.execute("SELECT * FROM custody WHERE case_id=? ORDER BY seq",(case_id,)).fetchall()
            previous=ZERO_HASH;first_invalid=None;reason=None
            if not rows:first_invalid=1;reason="Missing initial case-created custody entry."
            for i,r in enumerate(rows,1):
                try:
                    payload={"case_id":r["case_id"],"seq":r["seq"],"timestamp":r["timestamp"],"action":r["action"],
                             "evidence_id":r["evidence_id"],"actor":r["actor"],"detail":json.loads(r["detail_json"]),"previous_hash":r["previous_hash"]}
                    digest=_sha(_json(payload).encode("utf-8"))
                except (ValueError,TypeError):
                    first_invalid=i;reason="Invalid custody payload.";break
                if r["seq"]!=i or r["previous_hash"]!=previous or r["hash"]!=digest or (i==1 and r["action"]!="case_created"):
                    first_invalid=i;reason="Sequence, predecessor or captured digest mismatch.";break
                previous=r["hash"]
            ok=first_invalid is None
            return {"case_id":case_id,"ok":ok,"valid":ok,"status":"verified" if ok else "mismatch",
                    "entries":len(rows),"entry_count":len(rows),"first_invalid":first_invalid,"reason":reason,
                    "head_hash":previous,"limitation":"Local hash chain has no external anchor or trusted timestamp. A privileged database writer may rewrite or truncate a chain."}
    def annotate(self,case_id,evidence_id,locator,text):
        """Annotate a validated derivative citation without changing original bytes."""
        text=_text(text,"Annotation",12000)
        if not isinstance(locator,dict) or locator.get("type") not in ("line","record","page") or type(locator.get("index")) is not int or locator["index"]<1:
            raise ValueError("Use a one-based evidence line, row/record or page citation.")
        clean={"type":locator["type"],"index":locator["index"]}
        now=_now();aid=_id()
        with self.lock,self.db:
            self._writable(case_id)
            if not any(r["locator"]==clean for r in self.get_evidence(case_id,evidence_id)["records"]):
                raise ValueError("Citation not found in this evidence.")
            self.db.execute("INSERT INTO annotations VALUES(?,?,?,?,?,?)",(aid,case_id,evidence_id,_json(clean),text,now))
            self._append(case_id,"annotation_added",{"annotation_id":aid,"locator":clean,"note_sha256":_sha(text.encode("utf-8"))},evidence_id)
            return {"id":aid,"case_id":case_id,"evidence_id":evidence_id,"locator":clean,"text":text,"created_at":now}
    def list_annotations(self,case_id):
        with self.lock:
            self._case(case_id);out=[]
            for r in self.db.execute("SELECT * FROM annotations WHERE case_id=? ORDER BY created_at,id",(case_id,)):
                d=dict(r);d["locator"]=json.loads(d.pop("locator_json"));out.append(d)
            return out
    def set_finding(self,case_id,key,status,note=""):
        """Record analyst review state only, not legal guilt or authenticity."""
        key=_text(key,"Finding key",220);status=_choice(status,FINDING_STATUSES,"finding review status")
        note=_text(note,"Review note",12000,False);now=_now()
        with self.lock,self.db:
            self._writable(case_id)
            previous=self.db.execute("SELECT status FROM findings WHERE case_id=? AND key=?",(case_id,key)).fetchone()
            self.db.execute("INSERT INTO findings VALUES(?,?,?,?,?) ON CONFLICT(case_id,key) DO UPDATE SET status=excluded.status,note=excluded.note,updated_at=excluded.updated_at",
                            (case_id,key,status,note,now))
            self._append(case_id,"finding_reviewed",{"finding_key":key,"previous":previous["status"] if previous else None,
                    "status":status,"note_sha256":_sha(note.encode("utf-8"))})
            self.db.execute("UPDATE cases SET updated_at=? WHERE id=?",(now,case_id))
            return {"case_id":case_id,"key":key,"status":status,"note":note,"updated_at":now}
    def list_findings(self,case_id):
        with self.lock:
            self._case(case_id)
            return [dict(r) for r in self.db.execute("SELECT * FROM findings WHERE case_id=? ORDER BY updated_at,key",(case_id,))]
    def sample_case(self):
        """Make an explicitly synthetic training case with generated bytes only."""
        case=self.create_case("Fictional training case — sample digital evidence",
             "Generated non-government training records; not real evidence or a claim about any person, event or organisation.",priority="medium",synthetic=True)
        cid=case["id"]
        csv_data=("timestamp,actor,action,device,source_ip,detail\n"
                  "2027-01-06T08:00:00+03:00,analyst-a,login,lab-workstation,192.0.2.10,fictional successful sign-in\n"
                  "2027-01-06T08:02:00+03:00,analyst-a,file_open,lab-workstation,192.0.2.10,fictional report A\n"
                  "2027-01-06T08:07:00+03:00,analyst-b,file_save,lab-storage,192.0.2.20,fictional report B\n"
                  "2027-01-06T08:10:00+03:00,analyst-a,logout,lab-workstation,192.0.2.10,fictional sign-out\n").encode("utf-8")
        json_data=_json([{"timestamp":"2027-01-06T08:02:05+03:00","actor":"analyst-a","action":"access_recorded","device":"lab-storage","source_ip":"192.0.2.10","detail":"Synthetic audit check"},
                         {"timestamp":"2027-01-06T08:07:05+03:00","actor":"analyst-b","action":"save_recorded","device":"lab-storage","source_ip":"192.0.2.20","detail":"Synthetic audit check"}]).encode("utf-8")
        log_data=("2027-01-06T08:04:00+03:00 lab-workstation fictional status check completed\n"
                  "2027-01-06T08:12:00+03:00 lab-storage fictional evidence collection note captured\n").encode("utf-8")
        for name,data in (("fictional_activity.csv",csv_data),("fictional_audit.json",json_data),("fictional_notes.log",log_data)):
            self.import_evidence(cid,name,data,source="ATHAR generated fictional training data",synthetic=True,authorized=False)
        self.add_note(cid,"All records generated in memory. Documentation-range addresses, fictional actors and systems. Analyst review only.")
        return self.get_case(cid)

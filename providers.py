"""Interchangeable local-only investigator boundary. No network provider included."""
from typing import Protocol
from investigator import analyze,retrieve,capabilities
class LocalInvestigator(Protocol):
    def capabilities(self)->dict: ...
    def analyze(self,records:list,*,case_id:str,timezone:str|None,method:str)->dict: ...
    def retrieve(self,records:list,question:str,*,case_id:str,limit:int)->dict: ...
class ExtractiveProvider:
    """Transparent lexical retrieval plus locally installed numeric detectors."""
    def capabilities(self):
        return capabilities()
    def analyze(self,records,*,case_id,timezone,method):
        return analyze(records,case_id=case_id,timezone=timezone,method=method)
    def retrieve(self,records,question,*,case_id,limit):
        return retrieve(records,question,case_id=case_id,limit=limit)

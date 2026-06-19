from pydantic import BaseModel


class ScanRequest(BaseModel):
    target_url: str


class ScanResponse(BaseModel):
    scan_id: str


class Finding(BaseModel):
    endpoint: str
    severity: str
    vuln_type: str
    description: str
    confirmed: bool = False

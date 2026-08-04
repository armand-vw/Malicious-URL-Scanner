"""Pydantic schemas for API requests and scan results."""

from pydantic import BaseModel, Field, HttpUrl
from typing import Optional, Literal


class ScanRequest(BaseModel):
    url: str


class BatchScanRequest(BaseModel):
    urls: list[str] = Field(..., min_length=1, max_length=100)


class ComponentResult(BaseModel):
    name: str
    score: float
    risk_level: Literal["Low", "Medium", "High", "none"]
    details: list[str]
    status: str


class ScanResult(BaseModel):
    url: str
    normalized_url: str
    final_score: float
    risk_level: Literal["Low", "Medium", "High"]
    summary: str
    components: list[ComponentResult]
    scan_duration_ms: float

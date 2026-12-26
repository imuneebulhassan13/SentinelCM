from datetime import datetime
from typing import Literal, Optional

from pydantic import BaseModel, Field

AlertStatus = Literal["open", "investigating", "resolved", "false_positive"]


class TriageHistoryEntry(BaseModel):
    status: AlertStatus
    by: str
    at: str
    assigned_to: Optional[str] = None
    note: Optional[str] = None


class AlertTriageRequest(BaseModel):
    status: AlertStatus
    assigned_to: Optional[str] = Field(default=None, max_length=64)
    resolution_note: Optional[str] = Field(default=None, max_length=1000)


class AlertCreate(BaseModel):
    agent_id: str
    alert_type: str
    severity: str
    title: str
    message: str
    source: str
    event_id: int | None = None
    timestamp: datetime
    acknowledged: bool = False
    status: AlertStatus = "open"
    assigned_to: Optional[str] = None
    resolution_note: Optional[str] = None
    triage_history: list[TriageHistoryEntry] = Field(default_factory=list)
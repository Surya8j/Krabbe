"""Shared Pydantic base model that serializes naive datetime as UTC ISO with Z suffix."""
from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, model_serializer


class UTCModel(BaseModel):
    """BaseModel that emits datetime fields as ISO 8601 with trailing 'Z'.

    Naive datetimes stored in the DB are always UTC. Without 'Z' the browser
    treats them as local time, which causes date drift for users in UTC+ zones.
    """
    model_config = ConfigDict(from_attributes=True)

    @model_serializer(mode="wrap")
    def _serialize_utc(self, handler: Any) -> dict[str, Any]:
        result = handler(self)
        if isinstance(result, dict):
            for k, v in result.items():
                src = getattr(self, k, None)
                if isinstance(src, datetime):
                    result[k] = src.isoformat() + "Z"
        return result

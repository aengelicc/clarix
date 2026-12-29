"""The compliance frameworks to choose from, with their editions."""
from fastapi import APIRouter
from pydantic import BaseModel

from app.services.frameworks import FRAMEWORKS

router = APIRouter()


class FrameworkInfo(BaseModel):
    key: str  # to choose it with
    name: str
    label: str
    about: str
    edition: str
    current: bool
    ai_only: bool
    source: str
    checked: str
    upcoming: str


@router.get("/frameworks", response_model=list[FrameworkInfo])
def list_frameworks():
    """The current editions first."""
    return [FrameworkInfo.model_validate(f, from_attributes=True) for f in FRAMEWORKS.values()]

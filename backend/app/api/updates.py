"""Whether there are newer frameworks, rules and scanners."""
from fastapi import APIRouter

from app.services import updates

router = APIRouter()


@router.get("/updates", response_model=updates.UpdateReport | None)
def last_check():
    """The last answer. It looks again once a day, unless UPDATE_CHECK is false."""
    return updates.daily()


@router.post("/updates/check", response_model=updates.UpdateReport)
def check_now():
    return updates.check()

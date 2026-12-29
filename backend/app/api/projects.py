"""API routes for projects: their history, the lifetime report and what people decide about findings."""
import re

from fastapi import APIRouter, HTTPException, Response
from pydantic import BaseModel, Field

from app.services import history, lifetime, projects, scans
from app.services.history import DecisionInput, HistoryError
from app.services.lifetime import Lifetime, ProjectSummary
from app.services.lifetime_report import MEDIA_TYPES, Format, render

router = APIRouter()


class ProjectChange(BaseModel):
    name: str = Field(min_length=1, max_length=200, pattern=r"\S")


class ProjectJoin(BaseModel):
    other_id: str  # the project that goes into this one


class SharedDecision(DecisionInput):
    finding_ids: list[str] = Field(min_length=1, max_length=20_000)


class ScanLabel(BaseModel):
    label: str = Field(max_length=100)  # empty removes it


def _check(project_id: str) -> None:
    if not projects.exists(project_id):
        raise HTTPException(status_code=404, detail="Project not found.")


def _build(project_id: str, start: str | None, end: str | None) -> Lifetime:
    _check(project_id)
    try:
        return lifetime.build_lifetime(project_id, start, end)
    except HistoryError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e


@router.get("/projects", response_model=list[ProjectSummary])
def list_projects():
    """Projects, the one with the latest scan first."""
    return lifetime.list_projects()


@router.patch("/projects/{project_id}", status_code=204)
def rename_project(project_id: str, body: ProjectChange):
    _check(project_id)
    projects.rename(project_id, body.name.strip())


@router.post("/projects/{project_id}/join", status_code=204)
def join_project(project_id: str, body: ProjectJoin):
    """Move the scans and the history of another project into this one. This cannot be undone."""
    _check(project_id)
    _check(body.other_id)
    try:
        history.join(project_id, body.other_id)
    except HistoryError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e


@router.delete("/projects/{project_id}", status_code=204)
def delete_project(project_id: str):
    """Delete a project with all its scans, reports and history. This cannot be undone."""
    _check(project_id)
    try:
        scans.delete_project(project_id)
    except scans.ScanBusy:
        raise HTTPException(status_code=409, detail="A scan of this project is still running. Cancel it first.") from None


@router.get("/projects/{project_id}/history", response_model=Lifetime)
def get_history(project_id: str, start: str | None = None, end: str | None = None):
    """What became of every finding. `start` and `end` are dates or labels of scans."""
    return _build(project_id, start, end)


@router.get("/projects/{project_id}/report")
def get_lifetime_report(project_id: str, format: Format = "html", start: str | None = None, end: str | None = None):
    """The lifetime report as a file."""
    life = _build(project_id, start, end)
    try:
        content = render(life, format)
    except HistoryError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e
    name = re.sub(r"[^A-Za-z0-9.-]+", "-", life.project).strip("-.") or "project"
    return Response(content=content, media_type=MEDIA_TYPES[format], headers={
        "Content-Disposition": f'attachment; filename="clarix-lifetime-{name}.{format}"',
        "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'",
    })


@router.post("/projects/{project_id}/findings/{finding_id}/decisions", status_code=204)
def decide(project_id: str, finding_id: str, body: DecisionInput):
    """Record what a person decided about a finding, or a note."""
    _check(project_id)
    try:
        history.decide(project_id, finding_id, body)
    except HistoryError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e


@router.post("/projects/{project_id}/decisions")
def decide_together(project_id: str, body: SharedDecision) -> dict[str, int]:
    """Record one decision of a person about several findings that are not confirmed as fixed. All of them or none."""
    _check(project_id)
    try:
        return {"recorded": history.decide_together(project_id, body.finding_ids, body)}
    except HistoryError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e


@router.put("/projects/{project_id}/scans/{history_scan_id}/label", status_code=204)
def label_scan(project_id: str, history_scan_id: int, body: ScanLabel):
    """Name a scan, for example after a release."""
    if not history.set_label(project_id, history_scan_id, body.label):
        raise HTTPException(status_code=404, detail="Scan not found.")

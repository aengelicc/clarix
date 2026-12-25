"""Reminders about dependency files, for when no scanner looked the packages up."""
from pathlib import Path

from app.core.models import Category, Issue, Severity

DEPENDENCY_FILES = {
    "requirements.txt": "Python dependencies",
    "Pipfile": "Python dependencies",
    "poetry.lock": "Python dependencies",
    "package.json": "Node.js dependencies",
    "package-lock.json": "Node.js dependencies",
    "yarn.lock": "Node.js dependencies",
    "pom.xml": "Java Maven dependencies",
    "build.gradle": "Java Gradle dependencies",
    "go.mod": "Go dependencies",
    "Cargo.toml": "Rust dependencies",
    "Gemfile": "Ruby dependencies",
    "composer.json": "PHP dependencies",
}


def check_dependencies(repo_path: str) -> list[Issue]:
    issues = []
    repo = Path(repo_path)
    for dep_file, dep_type in DEPENDENCY_FILES.items():
        if (repo / dep_file).exists():
            issues.append(Issue(
                category=Category.SECURITY,
                severity=Severity.MEDIUM,
                file=dep_file,
                line=None,
                description=f"{dep_type} file found. Dependencies may contain known vulnerabilities.",
                recommendation="Run vulnerability scan: pip-audit / npm audit / OWASP Dependency-Check. Review and update outdated packages before deployment.",
                source="security_scanner"
            ))
    return issues

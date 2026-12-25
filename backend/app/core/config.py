"""Application configuration via environment variables."""
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings

_HERE = Path(__file__).parent


class Settings(BaseSettings):
    llm_provider: str = "openai"
    openai_api_key: str | None = None
    openai_model: str = "gpt-4o"
    anthropic_api_key: str | None = None
    anthropic_model: str = "claude-sonnet-4-6"
    github_pat: str | None = None

    # When set, all API endpoints require "Authorization: Bearer <token>".
    # When unset, only requests from this machine are accepted.
    api_secret_token: str | None = None

    # Accept requests without a token from other addresses too. Only for setups
    # where the port itself is reachable from this machine alone, such as the
    # bundled docker-compose.yml.
    allow_unauthenticated: bool = False

    # Comma-separated list of local base paths that may be scanned. When empty,
    # requests from this machine may scan any path and others may scan none.
    allowed_local_paths: str | None = None

    # Comma-separated hosts that repositories may be cloned from, and the subset
    # that the GitHub token may be sent to.
    allowed_git_hosts: str = "github.com,gitlab.com,bitbucket.org"
    github_token_hosts: str = "github.com"

    # Static scan limit. Larger source files are reported as not scanned.
    max_static_file_size_kb: int = 5120

    # External scanners to run: "all", "none", or a comma-separated list such as
    # "bandit,gitleaks". See app/services/external_scanners.py.
    scanners: str = "all"
    scanner_timeout_seconds: int = Field(default=900, ge=1)
    # OSV-Scanner sends package names and versions to api.osv.dev. When true, it
    # downloads the vulnerability databases and looks them up locally instead.
    osv_offline: bool = False

    # Comma-separated hosts that load tests may be sent to. List only systems that
    # you own. When unset, people on this machine may test this machine only.
    load_test_hosts: str | None = None
    load_test_max_users: int = Field(default=200, ge=1)

    # AI review limits. Static rules still run on files beyond these.
    max_files: int = 100
    max_file_size_kb: int = 500
    max_file_tokens: int = 8000  # longer files are sent in parts of this size
    # The longest reply to accept. You pay for the length that is used, not for this limit.
    ai_reply_tokens: int = Field(default=16000, ge=1000, le=21000)

    # A fix plan asks the AI about this many problems per request, worst first.
    # Problems beyond the last request keep Clarix's built-in advice.
    plan_tasks_per_request: int = Field(default=8, ge=1)
    plan_max_requests: int = Field(default=5, ge=1)

    # How many files are sent to the AI at the same time.
    ai_concurrency: int = Field(default=4, ge=1)

    # Scans that run at the same time. Others wait their turn.
    max_concurrent_scans: int = Field(default=2, ge=1)

    # Where scans, reports, AI replies and temporary clones are kept.
    data_dir: str = "~/.clarix"

    # AI replies are kept on disk, so that a resumed or repeated scan does not
    # pay for the same file twice (see app/services/llm_cache.py).
    llm_cache_enabled: bool = True
    llm_cache_ttl_seconds: int = 7 * 24 * 3600  # one week
    llm_cache_max_entries: int = 20_000

    # Cross-file context for per-file LLM mode. When enabled, the analyzer
    # follows the file's same-repo imports and inlines a budget-capped
    # snippet of each (top 100 lines) into the LLM prompt. Off by default
    # because it costs tokens on every per-file scan.
    cross_file_context_enabled: bool = False
    cross_file_context_max_tokens: int = 2000

    class Config:
        env_file = str(_HERE.parent.parent / ".env")
        env_file_encoding = "utf-8"


settings = Settings()

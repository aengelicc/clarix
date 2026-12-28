"""Settings of the application."""
from dataclasses import dataclass


@dataclass
class Settings:
    mask_personal_data: bool = True  # in every file that leaves the application
    page_size: int = 50


settings = Settings()

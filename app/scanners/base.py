from abc import ABC, abstractmethod
from typing import List
from pathlib import Path
from app.core.models import SkillMetadata, Finding

class BaseScanner(ABC):
    @abstractmethod
    def scan(self, skill_id: str, metadata: SkillMetadata, folder_path: Path) -> List[Finding]:
        """
        Runs scan logic and returns list of findings.
        """
        pass

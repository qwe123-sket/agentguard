"""Shared pytest fixtures."""

import pytest

from promptsentinel.core.config import PROJECT_ROOT


@pytest.fixture
def project_root():
    return PROJECT_ROOT

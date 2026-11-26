"""Custom exceptions."""


class PromptSentinelError(Exception):
    """Base exception for the framework."""


class ConfigurationError(PromptSentinelError):
    """Invalid or missing configuration."""


class TestCaseLoadError(PromptSentinelError):
    """Failed to load test cases."""


class DetectorError(PromptSentinelError):
    """Detector execution failed."""


class ModelNotAvailableError(DetectorError):
    """ML model dependencies or weights unavailable."""

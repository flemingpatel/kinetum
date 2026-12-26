"""Configuration module for the Kinetum physical-I/O validation framework."""

from .limits import CONSTANTS
from .run import BackendConfig, EpochConfig, PacketConfig, ProcessConfig, TestConfig
from .profiles import (
    BackendProfile,
    BackendType,
    DEPLOYMENT_SPECS,
    DeploymentMode,
    DeploymentSpec,
    PortSpec,
    StreamTopologyProfile,
    StorageProfile,
    TestType,
    TrafficDriverType,
)
from ..results import TestResult, EpochTestResult, TestSuiteResult, PacketStats, AnalysisResult


__all__ = [
    "CONSTANTS",
    "BackendConfig",
    "BackendProfile",
    "BackendType",
    "DEPLOYMENT_SPECS",
    "DeploymentMode",
    "DeploymentSpec",
    "EpochConfig",
    "PacketConfig",
    "PortSpec",
    "ProcessConfig",
    "StreamTopologyProfile",
    "StorageProfile",
    "TestConfig",
    "TestType",
    "TestResult",
    "EpochTestResult",
    "TestSuiteResult",
    "TrafficDriverType",
    "PacketStats",
    "AnalysisResult",
]

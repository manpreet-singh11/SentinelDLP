"""
Simulation and Demonstration Subsystem for SentinelDLP.
Includes TestDataGenerator, SCENARIOS definition, and SimulationEngine.
"""
from .test_data_generator import TestDataGenerator
from .scenarios import SCENARIOS
from .simulator import SimulationEngine

__all__ = [
    "TestDataGenerator",
    "SCENARIOS",
    "SimulationEngine"
]

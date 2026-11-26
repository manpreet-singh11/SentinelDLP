"""
Alerting Subsystem for SentinelDLP.
Includes EmailAlertService, AlertTemplates, and AlertManager.
"""
from .email_alert import EmailAlertService
from .alert_templates import AlertTemplates
from .alert_manager import AlertManager

__all__ = [
    "EmailAlertService",
    "AlertTemplates",
    "AlertManager"
]

"""
SMTP Email Alert Service for SentinelDLP.
Dispatches encrypted (TLS) notifications using Python's standard smtplib and EmailMessage.
Supports simulated / mock delivery for local lab environments and environment-variable secrets.
"""
import os
import smtplib
import logging
from email.message import EmailMessage
from typing import Dict, Any, List, Optional, Tuple

logger = logging.getLogger("SentinelDLP.Alerts.EmailAlert")

class EmailAlertService:
    """Delivers security alerts to configured SOC mailboxes via SMTP."""

    def __init__(self, config: Dict[str, Any]):
        cfg = config.get("alerts", {})
        self.enabled = cfg.get("email_enabled", False)
        self.smtp_host = cfg.get("smtp_host", "smtp.gmail.com")
        self.smtp_port = cfg.get("smtp_port", 587)
        self.use_tls = cfg.get("smtp_use_tls", True)
        self.alert_from = cfg.get("alert_from", "sentineldlp-alerts@corp.local")
        self.default_recipients = cfg.get("alert_to", ["soc-team@corp.local"])

        # Fetch credentials from environment variables or directly from config
        user_env = cfg.get("smtp_user_env", "SENTINELDLP_SMTP_USER")
        pass_env = cfg.get("smtp_pass_env", "SENTINELDLP_SMTP_PASSWORD")
        self.smtp_user = os.getenv(user_env, "") or cfg.get("smtp_user", "")
        self.smtp_pass = os.getenv(pass_env, "") or cfg.get("smtp_pass", "")

    def test_connection(self, to_email: Optional[str] = None) -> Tuple[bool, str]:
        """
        Verify SMTP credentials by connecting, authenticating, and sending a test email.
        Returns (success_boolean, human_readable_message).
        """
        if not self.smtp_user or not self.smtp_pass:
            return False, "SMTP Username and Password must not be empty. Please enter your credentials."

        target = to_email or (self.default_recipients[0] if self.default_recipients else self.smtp_user)
        try:
            msg = EmailMessage()
            msg["Subject"] = "[TEST] SentinelDLP SMTP Configuration Verification"
            msg["From"] = self.alert_from or self.smtp_user
            msg["To"] = target
            msg.set_content(
                "Hello Security Operator,\n\n"
                "This is an automated verification test email from SentinelDLP.\n"
                "Your SMTP server parameters and authentication credentials have been verified successfully!\n\n"
                "SentinelDLP is now armed to dispatch real-time security alerts when threats occur.\n\n"
                "— SentinelDLP Defensive Cybersecurity Platform"
            )

            with smtplib.SMTP(self.smtp_host, self.smtp_port, timeout=12.0) as server:
                if self.use_tls:
                    server.starttls()
                server.login(self.smtp_user, self.smtp_pass)
                server.send_message(msg)

            logger.info(f"SMTP connection test succeeded. Test email delivered to {target}")
            return True, f"Connection verified! Test email successfully delivered to {target}"
        except smtplib.SMTPAuthenticationError as e:
            err = f"Authentication Failed (Error 535): Invalid username or password. If using Gmail, make sure to generate and use a 16-character App Password (not your account password)."
            logger.error(f"{err}: {e}")
            return False, err
        except Exception as e:
            err = f"SMTP Connection Failed: {e}"
            logger.error(err)
            return False, err

    def send_alert(
        self,
        subject: str,
        body_text: str,
        body_html: Optional[str] = None,
        recipients: Optional[List[str]] = None
    ) -> bool:
        """
        Send an email alert.
        If SMTP credentials are not configured or email_enabled is False,
        safely simulates dispatch and logs the alert message without crashing.
        """
        target_recipients = recipients or self.default_recipients

        # Fallback simulation if SMTP is disabled or credentials missing
        if not self.enabled or not self.smtp_user or not self.smtp_pass:
            logger.info(
                f"[SIMULATED EMAIL ALERT] Subject: '{subject}' | To: {target_recipients} | "
                f"(Reason: email_enabled={self.enabled}, credentials configured={'YES' if self.smtp_user else 'NO'})"
            )
            return True

        try:
            msg = EmailMessage()
            msg["Subject"] = subject
            msg["From"] = self.alert_from
            msg["To"] = ", ".join(target_recipients)
            msg.set_content(body_text)

            if body_html:
                msg.add_alternative(body_html, subtype="html")

            with smtplib.SMTP(self.smtp_host, self.smtp_port, timeout=10.0) as server:
                if self.use_tls:
                    server.starttls()
                server.login(self.smtp_user, self.smtp_pass)
                server.send_message(msg)

            logger.info(f"Successfully dispatched security alert email to {target_recipients}")
            return True
        except Exception as e:
            logger.error(f"Failed to dispatch email alert: {e}")
            return False

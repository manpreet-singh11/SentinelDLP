"""
Synthetic Test Data Generator for SentinelDLP.
Generates safe, non-sensitive sample files across classification tiers
(public, internal, confidential, restricted, critical) for laboratory testing and demonstrations.
"""
import os
import logging
from typing import Dict, List

logger = logging.getLogger("SentinelDLP.Simulation.DataGenerator")

class TestDataGenerator:
    """Creates structured mock test data folders and synthetic files."""

    def __init__(self, base_dir: str = "./simulation_data"):
        self.base_dir = os.path.abspath(base_dir)

    def generate_all(self) -> Dict[str, List[str]]:
        """Generate test environment directories and mock files."""
        tiers = {
            "public": [
                ("public_announcement.txt", "Welcome to the corporate portal. Office hours are 9am - 5pm."),
                ("system_requirements.md", "# System Requirements\nPython 3.11+, 8GB RAM, 10GB disk space.")
            ],
            "internal": [
                ("internal_staff_guide.docx", "Internal onboarding guidelines for new engineering staff members."),
                ("weekly_sync_notes.txt", "Engineering team sprint review notes and project milestones.")
            ],
            "confidential": [
                ("q3_financial_results.csv", "Quarter,Revenue,Expenses,NetProfit\nQ1,500000,320000,180000\nQ2,620000,340000,280000\nQ3,750000,410000,340000"),
                ("employee_salary_audit.xlsx", "ID,Name,Department,Salary,Contact\n101,John Doe,Finance,95000,john.doe@corp.example\n102,Jane Roe,Legal,115000,jane.roe@corp.example")
            ],
            "restricted": [
                ("merger_acquisition_strategy.pdf", "RESTRICTED: Project Falcon merger negotiations with partner companies."),
                ("customer_pii_export.csv", "CustID,Email,Phone\nC-901,customer.a@consumer.example,555-019-2831\nC-902,customer.b@consumer.example,555-019-2832")
            ],
            "critical": [
                ("production_cloud_keys.pem", "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA0mockKeyHeaderSentinelDLPDefenseLabTestingOnly123456\n-----END RSA PRIVATE KEY-----"),
                ("db_master_credentials.txt", "DATABASE_URL=postgresql://postgres:MasterDBPassword2026!@10.0.0.5:5432/core\nAPI_KEY=sec_live_99a8b7c6d5e4f3a2b1c09988776655")
            ],
            "destination": [],
            "simulated_usb": [],
            "backup": []
        }

        created_files = {}
        for folder, files in tiers.items():
            folder_path = os.path.join(self.base_dir, folder)
            os.makedirs(folder_path, exist_ok=True)
            created_files[folder] = []

            for filename, content in files:
                file_path = os.path.join(folder_path, filename)
                try:
                    with open(file_path, "w", encoding="utf-8") as f:
                        f.write(content)
                except (PermissionError, OSError):
                    if not os.path.exists(file_path):
                        logger.warning(f"Could not create simulation test file: {file_path}")
                created_files[folder].append(file_path)

        logger.info(f"Synthetic test environment initialized at {self.base_dir}")
        return created_files

"""
Professional Security Alert Templates for SentinelDLP.
Generates structured Plaintext and HTML email formats for Security Operations Center (SOC) teams.
Excludes raw sensitive content and includes complete detection explainability.
"""
from typing import Dict, Any, List

class AlertTemplates:
    """Provides formatted templates for security incident notifications."""

    @staticmethod
    def render_incident_email_text(incident: Dict[str, Any], events: List[Dict[str, Any]]) -> str:
        """Generate plain-text email body."""
        reasons_str = "\n".join([f"  - {r}" for r in incident.get("detection_reasons", [])])
        files_count = incident.get("affected_files_count", len(events))
        
        sample_files = []
        for e in events[:5]:
            fname = e.get("filename", "unknown")
            sens = e.get("sensitivity", "UNKNOWN")
            h = e.get("hash_after") or e.get("hash_before") or "N/A"
            h_short = h[:16] + "..." if len(h) > 16 else h
            sample_files.append(f"  * {fname} [{sens}] (SHA-256: {h_short})")

        files_str = "\n".join(sample_files)
        if files_count > 5:
            files_str += f"\n  * ... and {files_count - 5} more files."

        return f"""================================================================================
SENTINELDLP SECURITY ALERT - {incident.get('severity', 'HIGH')}
================================================================================

Incident ID:     {incident.get('id')}
Severity:        {incident.get('severity')}
Risk Score:      {incident.get('risk_score')}/100
Title:           {incident.get('title')}
User Account:    {incident.get('user')}
Source Path:     {incident.get('source')}
Destination:     {incident.get('destination')}
Affected Files:  {files_count}
Status:          {incident.get('status', 'NEW')}

DETECTION REASONS:
{reasons_str or '  - Suspicious file transfer activity'}

SAMPLE AFFECTED FILES:
{files_str or '  - None listed'}

RECOMMENDED INCIDENT RESPONSE ACTIONS:
  1. Access SentinelDLP Forensic Investigation Dashboard to inspect complete evidence timeline.
  2. Verify if destination removable media or share is authorized for user '{incident.get('user')}'.
  3. Validate cryptographic SHA-256 evidence hashes against the secure chain-of-custody ledger.
  4. If this is an approved administrative backup, mark status as FALSE_POSITIVE in the console.

--
SentinelDLP Automated Endpoint Defense Engine
Do not reply directly to this automated alert.
"""

    @staticmethod
    def render_incident_email_html(incident: Dict[str, Any], events: List[Dict[str, Any]]) -> str:
        """Generate responsive HTML email body."""
        sev = incident.get("severity", "HIGH")
        color = "#e53e3e" if sev == "CRITICAL" else "#dd6b20" if sev == "HIGH" else "#3182ce"
        
        reasons_items = "".join([f"<li>{r}</li>" for r in incident.get("detection_reasons", [])])
        
        rows = ""
        for e in events[:5]:
            h = e.get("hash_after") or e.get("hash_before") or "N/A"
            h_short = h[:12] + "..." if len(h) > 12 else h
            rows += f"""
            <tr>
                <td style="padding: 8px; border-bottom: 1px solid #edf2f7;">{e.get('filename')}</td>
                <td style="padding: 8px; border-bottom: 1px solid #edf2f7;"><span style="background: #edf2f7; padding: 2px 6px; border-radius: 4px; font-weight: bold;">{e.get('sensitivity')}</span></td>
                <td style="padding: 8px; border-bottom: 1px solid #edf2f7; font-family: monospace;">{h_short}</td>
            </tr>
            """

        return f"""<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<style>
body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; background-color: #f7fafc; margin: 0; padding: 20px; }}
.container {{ max-width: 680px; margin: 0 auto; background: #ffffff; border-radius: 8px; overflow: hidden; border: 1px solid #e2e8f0; }}
.header {{ background: {color}; color: #ffffff; padding: 24px; }}
.header h1 {{ margin: 0; font-size: 20px; text-transform: uppercase; letter-spacing: 1px; }}
.badge {{ background: rgba(255,255,255,0.25); padding: 4px 10px; border-radius: 4px; font-size: 12px; font-weight: bold; margin-top: 8px; display: inline-block; }}
.content {{ padding: 24px; color: #2d3748; }}
.meta-table {{ width: 100%; border-collapse: collapse; margin-bottom: 20px; }}
.meta-table td {{ padding: 8px 0; }}
.meta-label {{ color: #718096; width: 140px; font-weight: 500; }}
.meta-value {{ font-weight: 600; }}
.section-title {{ font-size: 15px; font-weight: 700; border-bottom: 2px solid #edf2f7; padding-bottom: 8px; margin-top: 24px; margin-bottom: 12px; color: #1a202c; }}
.reasons-list {{ background: #fff5f5; border-left: 4px solid {color}; padding: 12px 16px 12px 30px; margin: 0 0 20px 0; border-radius: 0 4px 4px 0; }}
.data-table {{ width: 100%; border-collapse: collapse; text-align: left; font-size: 13px; }}
.data-table th {{ background: #f7fafc; padding: 8px; color: #4a5568; border-bottom: 2px solid #e2e8f0; }}
.footer {{ background: #edf2f7; padding: 16px 24px; font-size: 12px; color: #718096; text-align: center; }}
</style>
</head>
<body>
<div class="container">
    <div class="header">
        <h1>SentinelDLP Security Incident Alert</h1>
        <div class="badge">SEVERITY: {sev} &bull; RISK SCORE: {incident.get('risk_score')}/100</div>
    </div>
    <div class="content">
        <table class="meta-table">
            <tr><td class="meta-label">Incident ID:</td><td class="meta-value">{incident.get('id')}</td></tr>
            <tr><td class="meta-label">Summary:</td><td class="meta-value">{incident.get('title')}</td></tr>
            <tr><td class="meta-label">User Account:</td><td class="meta-value">{incident.get('user')}</td></tr>
            <tr><td class="meta-label">Source Path:</td><td class="meta-value" style="font-family: monospace; font-size: 12px;">{incident.get('source')}</td></tr>
            <tr><td class="meta-label">Destination:</td><td class="meta-value" style="font-family: monospace; font-size: 12px;">{incident.get('destination')}</td></tr>
            <tr><td class="meta-label">Total Files:</td><td class="meta-value">{incident.get('affected_files_count')}</td></tr>
        </table>

        <div class="section-title">DETECTION EXPLANATION</div>
        <ul class="reasons-list">
            {reasons_items or '<li>Suspicious file activity detected by policy rules</li>'}
        </ul>

        <div class="section-title">AFFECTED SAMPLES</div>
        <table class="data-table">
            <thead>
                <tr><th>Filename</th><th>Sensitivity</th><th>SHA-256 Digest</th></tr>
            </thead>
            <tbody>
                {rows}
            </tbody>
        </table>

        <div class="section-title">RECOMMENDED ACTIONS</div>
        <ol style="padding-left: 20px; line-height: 1.6; font-size: 13px;">
            <li>Review the full forensic timeline in the SentinelDLP Investigation console.</li>
            <li>Verify whether user '{incident.get('user')}' has authorization for outbound transfers to this destination.</li>
            <li>Examine evidence hashes and preserved metadata.</li>
        </ol>
    </div>
    <div class="footer">
        SentinelDLP Security Operations &bull; Automated Defense Subsystem
    </div>
</div>
</body>
</html>
"""

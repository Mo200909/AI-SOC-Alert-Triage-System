# RULES ENGINE: the original 17 regex rules, moved unchanged from main.py so they can be
# evaluated without Ollama (see rules_only_eval.py). Rules are frozen: do not tune them on held-out alerts.
import re
from dataclasses import dataclass


# Rule-based finding
@dataclass
class RuleResult:
    classification: str
    severity: str
    technique: str
    indicators: list[str]


class SecurityRulesEngine:
    """Deterministic rules for SOC triage."""
    
    def __init__(self):
        self.rules = [
            (r"lsass\.exe.*SAM|SAM.*lsass", "MALICIOUS", "CRITICAL", "T1003.001", "LSASS credential dumping"),
            (r"lsass\.exe.*access.*registry|lsass.*hive.*SAM", "MALICIOUS", "CRITICAL", "T1003.001", "LSASS registry access"),
            (r"mimikatz|procdump.*lsass", "MALICIOUS", "CRITICAL", "T1003.001", "Known credential dumping tool"),
            (r"chrome.*lsass|browser.*lsass", "MALICIOUS", "CRITICAL", "T1003.001", "Browser accessing LSASS"),
            (r"Registry.*HKLM.*\\Run|HKEY_LOCAL_MACHINE.*\\Run|Registry.*Run.*Key", "MALICIOUS", "HIGH", "T1547.001", "Registry Run Key persistence"),
            (r"Scheduled task created.*Public|Scheduled task created.*malicious", "MALICIOUS", "HIGH", "T1053.005", "Malicious scheduled task persistence"),
            (r"Scheduled task deleted.*antivirus|Scheduled task deleted.*security|Scheduled task deleted.*Windows Defender", "SUSPICIOUS", "MEDIUM", "T1562.001", "Defense evasion - security task deletion"),
            (r"failed.*login.*\d+|brute.*force|failed.*attempts.*\d+", "SUSPICIOUS", "HIGH", "T1110", "Brute force or credential stuffing"),
            (r"powershell.*-enc|powershell.*encoded", "MALICIOUS", "HIGH", "T1059.001", "Encoded PowerShell execution"),
            (r"Office.*powershell|Word.*PowerShell|Excel.*cmd|Access.*cmd|WINWORD.*powershell", "MALICIOUS", "HIGH", "T1059.001", "Office to shell execution"),
            (r"cmd\.exe.*spawned.*Office|cmd.*parent.*Excel|cmd.*parent.*Word", "MALICIOUS", "HIGH", "T1059.001", "Shell from Office"),
            (r"process.*enumeration|tasklist|Get-Process|whoami|ipconfig", "SUSPICIOUS", "MEDIUM", "T1057", "Process or system discovery"),
            (r"psexec|wmi.*exec|scheduled task.*remote", "SUSPICIOUS", "HIGH", "T1021.001", "Lateral movement technique"),
            (r"network connection.*unusual|rundll32.*http|no.*certificate|certificate.*invalid", "MALICIOUS", "HIGH", "T1071", "Potential C2 communication"),
            (r"account.*created.*admin|user.*added.*admin|new.*administrator", "SUSPICIOUS", "HIGH", "T1136.001", "Account creation with elevated privileges"),
            (r"successfully logged in|normal.*maintenance|clean verdict|trusted\.example|legitimate.*project", "BENIGN", "LOW", "NONE", "Benign activity"),
            (r"Windows Update|legitimate.*installation", "BENIGN", "LOW", "NONE", "System maintenance"),
        ]
    
    def analyze(self, alert_text: str) -> RuleResult:
        alert_lower = alert_text.lower()
        
        for pattern, classification, severity, technique, description in self.rules:
            if re.search(pattern, alert_lower, re.IGNORECASE):
                return RuleResult(
                    classification=classification,
                    severity=severity,
                    technique=technique,
                    indicators=[description],
                )
        
        return RuleResult(
            classification="BENIGN",
            severity="LOW",
            technique="NONE",
            indicators=["No suspicious indicators detected"],
        )

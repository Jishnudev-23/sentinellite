"""Names of the MITRE ATT&CK techniques that the rules use."""

# The tactics in the order of an attack. A technique can serve several; the main one is used.
TACTICS = [
    "Execution",
    "Persistence",
    "Defense Evasion",
    "Command and Control",
    "Impact",
]

TECHNIQUES = {
    "T1027.010": ("Command Obfuscation", "Defense Evasion"),
    "T1036.005": ("Match Legitimate Name or Location", "Defense Evasion"),
    "T1036.008": ("Masquerade File Type", "Defense Evasion"),
    "T1047": ("Windows Management Instrumentation", "Execution"),
    "T1053.005": ("Scheduled Task", "Persistence"),
    "T1059": ("Command and Scripting Interpreter", "Execution"),
    "T1059.001": ("PowerShell", "Execution"),
    "T1071": ("Application Layer Protocol", "Command and Control"),
    "T1105": ("Ingress Tool Transfer", "Command and Control"),
    "T1140": ("Deobfuscate or Decode Files", "Defense Evasion"),
    "T1204.002": ("Malicious File", "Execution"),
    "T1218": ("System Binary Proxy Execution", "Defense Evasion"),
    "T1218.005": ("Mshta", "Defense Evasion"),
    "T1218.010": ("Regsvr32", "Defense Evasion"),
    "T1218.011": ("Rundll32", "Defense Evasion"),
    "T1486": ("Data Encrypted for Impact", "Impact"),
    "T1490": ("Inhibit System Recovery", "Impact"),
    "T1547.001": ("Registry Run Keys and Startup Folder", "Persistence"),
    "T1547.004": ("Winlogon Helper DLL", "Persistence"),
    "T1564.003": ("Hidden Window", "Defense Evasion"),
}

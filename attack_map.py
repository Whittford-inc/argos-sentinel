"""MITRE ATT&CK tagging for Argos Sentinel.

How tags are made (be honest about confidence):
- Threat actors: the ATT&CK group ID comes straight from the group's MITRE page link; technique IDs
  come from MITRE's own technique names in the group data, matched to IDs below. Names that map to
  more than one technique (e.g. "Local Account", "Domains") are left untagged.
- Cyber (CISA KEV) and Legal items: MITRE does not publish CVE-to-technique mappings, so these
  tags are keyword/CWE rules (a heuristic), meant as a pointer, not an official mapping.
- Conflict and Trade rows are physical or economic events and get no ATT&CK tag.
Run update_attack.py (internet) to replace the technique table below with MITRE's own data."""
import json,os,re
B=os.path.dirname(os.path.abspath(__file__))
NAMES={ # technique name -> ID (unambiguous names only)
"Ingress Tool Transfer":"T1105","Malicious File":"T1204.002","Malicious Link":"T1204.001","PowerShell":"T1059.001","Spearphishing Attachment":"T1566.001","Spearphishing Link":"T1566.002","Spearphishing via Service":"T1566.003","Windows Command Shell":"T1059.003","Match Legitimate Resource Name or Location":"T1036.005","System Information Discovery":"T1082","Registry Run Keys / Startup Folder":"T1547.001","Web Protocols":"T1071.001","Scheduled Task":"T1053.005","File and Directory Discovery":"T1083","Valid Accounts":"T1078","File Deletion":"T1070.004","Data from Local System":"T1005","Exploit Public-Facing Application":"T1190","Visual Basic":"T1059.005","System Network Configuration Discovery":"T1016","LSASS Memory":"T1003.001","Remote System Discovery":"T1018","Windows Management Instrumentation":"T1047","Exploitation for Client Execution":"T1203","Process Discovery":"T1057","Archive via Utility":"T1560.001","System Owner/User Discovery":"T1033","Remote Desktop Protocol":"T1021.001","Deobfuscate/Decode Files or Information":"T1140","System Network Connections Discovery":"T1049","Disable or Modify Tools":"T1562.001","Network Service Discovery":"T1046","Web Shell":"T1505.003","Drive-by Compromise":"T1189","Command Obfuscation":"T1027.010","JavaScript":"T1059.007","Local Data Staging":"T1074.001","Modify Registry":"T1112","Exfiltration Over C2 Channel":"T1041","External Remote Services":"T1133","SMB/Windows Admin Shares":"T1021.002","Code Signing":"T1553.002","Security Software Discovery":"T1518.001","Windows Service":"T1543.003","Keylogging":"T1056.001","Rundll32":"T1218.011","Exfiltration to Cloud Storage":"T1567.002","Credentials from Web Browsers":"T1555.003","Software Packing":"T1027.002","Masquerade Task or Service":"T1036.004","Exploitation for Privilege Escalation":"T1068","Automated Collection":"T1119","Masquerading":"T1036","Python":"T1059.006","Native API":"T1106","Data Encrypted for Impact":"T1486","Query Registry":"T1012","Proxy":"T1090","Lateral Tool Transfer":"T1570","Hidden Window":"T1564.003","Non-Standard Port":"T1571","Obfuscated Files or Information":"T1027","Screen Capture":"T1113","SSH":"T1021.004","NTDS":"T1003.003","Command and Scripting Interpreter":"T1059","Mshta":"T1218.005","System Service Discovery":"T1007","Brute Force":"T1110","Network Share Discovery":"T1135","Service Execution":"T1569.002","Vulnerability Scanning":"T1595.002","Process Injection":"T1055","System Time Discovery":"T1124","Protocol Tunneling":"T1572","Security Account Manager":"T1003.002","Clear Windows Event Logs":"T1070.001","Trusted Relationship":"T1199","Remote Email Collection":"T1114.002","Archive Collected Data":"T1560","Hidden Files and Directories":"T1564.001","Multi-hop Proxy":"T1090.003","OS Credential Dumping":"T1003","Non-Application Layer Protocol":"T1095","Credentials from Password Stores":"T1555","Credentials In Files":"T1552.001","Symmetric Cryptography":"T1573.001","Standard Encoding":"T1132.001","Encrypted/Encoded File":"T1027.013","Upload Malware":"T1608.001","Bidirectional Communication":"T1102.002"}
EXTRA={"T1195":"Supply Chain Compromise","T1498":"Network Denial of Service","T1499":"Endpoint Denial of Service","T1566":"Phishing","T1041":"Exfiltration Over C2 Channel","T1486":"Data Encrypted for Impact","T1210":"Exploitation of Remote Services","T1078":"Valid Accounts","T1583.003":"Virtual Private Server","T1583":"Acquire Infrastructure"}
try:  # optional authoritative table written by update_attack.py
    NAMES.update(json.load(open(os.path.join(B,"attack_techniques.json"),encoding="utf-8")))
except Exception:pass
ID2NAME={v:k for k,v in NAMES.items()};ID2NAME.update(EXTRA)
CLIENT=re.compile(r"chrome|firefox|safari|webkit|internet explorer|microsoft edge|office|word|excel|outlook|acrobat|adobe reader|flash|win32k|windows (?:shell|smartscreen)|chromium|libwebp|mshtml",re.I)
def kev(v):
    t=" ".join([v.get("vendorProject",""),v.get("product",""),v.get("vulnerabilityName",""),v.get("shortDescription","")]).lower();cw=set(v.get("cwes") or [])
    o=[]
    if "denial of service" in t or "denial-of-service" in t:o.append("T1499")
    if "privilege" in t or "elevat" in t:o.append("T1068")
    if re.search(r"\bsmb\b|remote desktop|\brdp\b|\brpc\b|remote services|remote procedure",t):o.append("T1210")
    if CLIENT.search(v.get("vendorProject","")+" "+v.get("product","")) or re.search(r"crafted (?:file|document|web page|html)|opens? a (?:malicious|specially crafted)",t):
        o.append("T1203")
        if re.search(r"web page|browser|html|visit",t):o.append("T1189")
    elif re.search(r"unauthenticated|remote attacker|remote code|network|web interface|api|http|vpn|gateway|firewall|server|management console",t):
        o.append("T1190")
    if cw & {"CWE-78","CWE-77","CWE-94","CWE-95","CWE-917","CWE-502"} and "T1190" in o:o.append("T1059")
    return list(dict.fromkeys(o))
LEG=[(r"ransomware","T1486"),(r"phish","T1566"),(r"supply[- ]chain|moveit","T1195"),(r"ddos|denial[- ]of[- ]service","T1498")]
def legal(h,s):
    t=(h+" "+s).lower();return [i for p,i in LEG if re.search(p,t)]
def actor(a):
    m=re.search(r"/groups/(G\d+)",a[5] if len(a)>5 else "");o=[m.group(1)] if m else []
    for n in a[4]:
        i=NAMES.get(n)
        if i and i not in o:o.append(i)
    return o
def label(i):
    return ID2NAME.get(i) or ("Group "+i if i.startswith("G") else i)

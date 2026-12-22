"""Evidence-led exposure guidance. Port observations are not vulnerability verdicts."""
RULES = {
    21: ('MEDIUM','FTP is reachable','Confirm whether FTP is required; prefer SFTP/FTPS and disable anonymous access.'),
    23: ('HIGH','Telnet is reachable','Replace Telnet with SSH and restrict management access to approved admin networks.'),
    80: ('INFO','Cleartext HTTP is reachable','Confirm whether HTTPS is also enforced; redirect sensitive traffic to TLS.'),
    389: ('MEDIUM','LDAP is reachable','Review directory exposure; prefer LDAPS or StartTLS where appropriate and restrict source networks.'),
    445: ('HIGH','SMB is reachable','Restrict SMB to trusted internal segments; block unnecessary access at network boundaries.'),
    1433: ('HIGH','Microsoft SQL service port is reachable','Restrict database access to application/administration hosts and enforce strong authentication.'),
    3306: ('HIGH','MySQL service port is reachable','Restrict database access to trusted hosts; verify authentication, patching, and TLS settings.'),
    3389: ('HIGH','RDP is reachable','Avoid direct internet exposure; require VPN or a controlled gateway and MFA.'),
    5432: ('HIGH','PostgreSQL service port is reachable','Restrict database access by firewall and verify authentication and TLS configuration.'),
    5900: ('HIGH','VNC is reachable','Restrict remote desktop access and require secure tunneling and strong authentication.'),
    6379: ('HIGH','Redis service port is reachable','Do not expose Redis to untrusted networks; bind to trusted interfaces and require access controls.'),
    9200: ('HIGH','Elasticsearch API port is reachable','Restrict the API to trusted application networks and verify authentication is enabled.'),
    27017: ('HIGH','MongoDB service port is reachable','Restrict database network access and verify authentication and authorization settings.'),
}

def assess(open_ports):
    findings=[]
    for item in open_ports:
        rule=RULES.get(item['port'])
        if not rule: continue
        severity,title,remediation=rule
        findings.append({'port':item['port'],'severity':severity,'title':title,'evidence':f"TCP port {item['port']} accepted a connection.",'remediation':remediation,'classification':'exposure-review'})
    return findings

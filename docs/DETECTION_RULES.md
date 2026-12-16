# SentinelX Detection Rules Catalog & Sigma Capabilities

## Supported Sigma Capabilities
SentinelX validates all standard Sigma YAML rules using `pySigma` (`SigmaRule.from_dict()`) and executes the following documented subset natively against the Common Event Model (CEM):

- **Field Modifiers**: Exact match (case-insensitive), `|contains`, `|contains|all`, `|startswith`, `|endswith`, `|re` (regex), `|gt`, `|gte`, `|lt`, `|lte`.
- **Conditions**: `selection`, `selection and not filter`, `selection1 or selection2`, `selection1 and selection2`, `1 of selection*`, `all of selection*`.
- **SentinelX Extensions**: `threshold` (`count`, `timeframe_seconds`, `group_by`), `correlation` (`rules`, `min_distinct_rules`, `timeframe_seconds`, `join_on`), and embedded `test_cases` (`positive` & `negative` fixtures).
- **Explicit Non-Claims**: SentinelX does not claim universal Sigma backend transpilation (Splunk SPL / KQL / EQL) or full Sigma `near` pipe syntax.

## Custom Rule Inventory (12 Original Rules)

| Rule ID | Title | Severity | Type | MITRE ATT&CK | pySigma |
| :--- | :--- | :---: | :---: | :--- | :---: |
| `sx-001-ssh-brute-force` | Repeated SSH Authentication Failures | High | Threshold (>=5 / 300s) | `T1110.001` | Valid |
| `sx-002-linux-sudo-sensitive` | Suspicious Sudo Access to Credential Files | High | Single-Event | `T1548.003` | Valid |
| `sx-003-linux-account-created` | Suspicious Local Linux Account Creation | Medium | Single-Event | `T1136.001` | Valid |
| `sx-004-encoded-powershell` | Encoded or Hidden PowerShell Execution | Critical | Single-Event | `T1059.001`, `T1027` | Valid |
| `sx-005-certutil-ingress` | Living-off-the-Land Payload Download via Certutil | High | Single-Event | `T1105`, `T1140` | Valid |
| `sx-006-lsass-credential-dump` | Suspicious LSASS Memory Access / Dump | Critical | Single-Event | `T1003.001` | Valid |
| `sx-007-nonstandard-c2-port` | Outbound Connection to Non-Standard C2 Port | High | Single-Event | `T1571` | Valid |
| `sx-008-suricata-ids-alert` | High or Critical Suricata Perimeter IDS Alert | Critical | Single-Event | `T1071.001` | Valid |
| `sx-009-dns-tunneling` | High-Entropy Long Subdomain DNS Tunneling | High | Threshold (>=4 / 300s) | `T1071.004` | Valid |
| `sx-010-large-outbound-exfil` | Large Outbound Network Data Transfer (>10 MB) | High | Single-Event | `T1041` | Valid |
| `sx-011-suspicious-c2-staging` | Suspicious C2 Domain or Staging URL | High | Single-Event | `T1105`, `T1071.001` | Valid |
| `sx-012-multistage-correlation` | Multi-Stage Intrusion Chain (30-Min Window) | Critical | Correlation (>=2 rules) | `T1110.001`, `T1059.001`, `T1041` | Extension |

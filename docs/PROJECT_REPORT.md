# NP-SS — Project Report (Development Draft)

## 1. Executive summary
NP-SS is a local-first network assessment utility for discovering reachable TCP ports on systems in an approved scope. It combines a Python engine, CLI, and local browser UI. Scan results are held in active process memory and are not written to scan-history or report files.

## 2. Problem and purpose
Organizations need visibility into network services reachable by users and adjacent systems. Unnecessary exposure expands attack surface; incomplete inventories complicate firewall review and remediation. NP-SS is a focused visibility aid, not a replacement for enterprise asset management, vulnerability management, or a full penetration test.

## 3. Current scope
Implemented: TCP connect checks; input validation; bounded concurrency and timeouts; common service hints; optional short response reads; AD-related port indicators; selected evidence-led exposure advisories and remediation notes; CLI; local UI; application-level non-persistence.
Not implemented: UDP scanning, authenticated directory enumeration, exploit validation, comprehensive service/version detection, TLS analysis, topology discovery, or automated remediation.

## 4. Methodology
1. Confirm written authorization and scope. 2. Validate target and port selection. 3. Resolve hostname. 4. Attempt TCP connections with bounded concurrency/timeouts. 5. Hold observations in process memory. 6. Add common service labels and optional short response. 7. Display results with limitations. 8. Clear the UI or close the process.

## 5. Authorized offensive-security use
During an authorized test, service discovery helps assess reachable attack surface and identify services requiring deeper validation. NP-SS does not exploit services. Validate findings with appropriate authorized procedures before calling anything a vulnerability.

## 6. Defensive use and remediation
Defenders can compare observed exposure with approved baselines, identify unexpected listening services, review firewall rules, and contact service owners. Confirm business need before restricting a port. Where exposure is unnecessary, apply host/network firewall rules and segmentation. Otherwise harden, patch, monitor, and document exceptions.

## 7. Threat perspective
Criminals may use reconnaissance to locate exposed services and weak configurations. Defenses include minimizing unnecessary exposure, segmentation, secure configuration, patching, strong authentication, centralized logging, and continuous asset inventory. This report intentionally avoids operational instructions for unauthorized compromise.

## 8. Active Directory indicators
Ports associated with AD infrastructure are investigation clues only. Their presence does not prove a host is a domain controller or that AD is vulnerable. Confirm host role and configuration through authorized inventory and authenticated assessment.

## 9. Privacy model
The application does not intentionally write scan results to disk. This is not guaranteed secure erasure from RAM or the operating system. Swap, crash dumps, browser memory, terminal scrollback, and external telemetry are outside the tool's complete control. There is no export function in this build.

## 10. Risk interpretation
An open port is an observation, not a vulnerability verdict. Establish service ownership, business purpose, exposure path, authentication, patch status, and access requirements before prioritizing remediation.

## 11. Validation plan
Test only on loopback and isolated labs. Verify input boundaries, port parsing, timeout behavior, concurrency limits, API authorization, and absence of result files. Record actual test outputs before marking validation complete.

## 12. Enterprise relevance
A lightweight scanner can support lab training, small-scope verification, and firewall review. Enterprise adoption would require stronger access control, audit policy, signed releases, change management, scale testing, and integration with asset/vulnerability management systems.

## 13. Ethics and limitations
Use only with explicit authorization. Respect scope, rate limits, maintenance windows, and data-handling rules. Current build is TCP-only and does not perform exploitation.

## 14. Future work
UDP with uncertainty states; protocol-specific fingerprints; TLS metadata; authenticated AD inventory integrations; richer remediation references; automated tests; packaging; and independent security review.

## 15. References
- NIST SP 800-115, Technical Guide to Information Security Testing and Assessment.
- NIST SP 800-41 Rev. 1, Guidelines on Firewalls and Firewall Policy.
- Python documentation: asyncio, socket, ipaddress.
- FastAPI documentation.
- OWASP Web Security Testing Guide.

**Status:** Draft for the development branch. Update claims only after implementation and testing; roadmap items are not implemented capabilities.

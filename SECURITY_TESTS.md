# Security testing

Manual testing using Postman, Keycloak and synthetic patient records. The following T01–T16 cases were reported as passing on the pre-audit implementation; this is not a claim that the full suite was rerun on audit-v2.

| ID | Scenario | Expected HTTP | Reported result |
| --- | --- | --- | --- |
| T01 | Public metadata | 200 | Pass |
| T02 | Missing access token | 401 | Pass |
| T03 | Invalid access token | 401 | Pass |
| T04 | Alice reads own record P101 | 200 | Pass |
| T05 | Alice reads Bob's record P102 | 403 | Pass |
| T06 | Bob reads own restricted record P102 | 200 | Pass |
| T07 | Bob reads Alice's record P101 | 403 | Pass |
| T08 | Doctor reads assigned normal record | 200 | Pass |
| T09 | Doctor reads assigned restricted record without RESTRICTED_READ | 403 | Pass |
| T10 | Doctor reads assigned restricted record with RESTRICTED_READ | 200 | Pass |
| T11 | Doctor reads unassigned restricted record despite RESTRICTED_READ | 403 | Pass |
| T12 | Unauthorized Patient search | 403 | Pass |
| T13 | Alice attempts PUT | 403 | Pass |
| T14 | Bob attempts PUT | 403 | Pass |
| T15 | Doctor attempts PUT | 403 | Pass |
| T16 | Valid token without an authorized role | 403 | Pass |

T01–T12 correspond to the recorded demonstration; T13–T16 are additional manually reported tests. Expected denials are successful security test outcomes.

## Audit extension

The project author reports that the audit tests, including AUDITOR access in Postman on audit-v2, were completed successfully. The table below distinguishes directly supplied log evidence from manually reported results; individual final HTTP responses and audit JSON were not supplied for independent review.

Observed server log excerpts from the initial audit version (prior to the dedicated AUDITOR container):

```text
AuditEvent stored: id=1002 operation=SEARCH_TYPE HTTP=401
AuditEvent stored: id=1003 operation=READ HTTP=200
```

These demonstrate that the interceptor reported successful persistence for an unauthenticated AuditEvent search and a successful read. They do not establish that all fields in the saved resources were inspected.

| Scenario | Expected | Verification status |
| --- | --- | --- |
| Successful Patient read produces AuditEvent | HTTP 200 and stored audit resource | Persistence reported in logs for READ/200 |
| Unauthenticated AuditEvent search produces AuditEvent | HTTP 401 and stored audit resource | Persistence reported in logs |
| Forbidden Patient read produces AuditEvent | HTTP 403 and stored audit resource | Pass (reported by project author) |
| AUDITOR searches AuditEvent using valid token | HTTP 200; FHIR Bundle | Pass (reported by project author) |
| Clinical user reads/searches AuditEvent | HTTP 403 | Pass (reported by project author; individual responses not supplied) |
| AUDITOR cannot access Patient or write AuditEvent | HTTP 403 | Pass (reported by project author; individual responses not supplied) |

Example for viewing audit persistence messages in PowerShell:

```powershell
docker logs hapi-fhir-secure-audit-v2-run 2>&1 | Select-String 'AuditEvent stored'
```

## Coverage limitations

The original test set does not independently isolate JWT signature, expiry, issuer or audience checks, nor the missing/unsupported confidentiality-label rule. Full regression and production security testing have not been demonstrated. Do not treat this selected test set as proof that all interfaces or attack scenarios are covered. Raw logs and exported tokens should not be published; use sanitized excerpts only.

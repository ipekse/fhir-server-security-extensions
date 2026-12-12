# FHIR Server Security — Custom Extensions

Patient-level access control and security auditing for a FHIR R4 server.

**Author:** Ipek Ozbilgic  
**Academic project:** Applications Security — UPC

## Project overview

This project extends the HAPI FHIR JPA Server Starter with server-side authentication and authorization to protect synthetic patient records against unauthorized access, including Broken Object Level Authorization (BOLA). It also adds FHIR AuditEvent-based security auditing.

The original FHIR server infrastructure is provided by [HAPI FHIR JPA Server Starter](https://github.com/hapifhir/hapi-fhir-jpaserver-starter). The security extensions and configuration changes are the focus of this academic project. The upstream base revision used for development was `377e6eb`.

## Source code and downloads

- **Portfolio download:** this repository contains only the project-specific Java security extensions, documentation and configuration/build changes in patch form. It does not redistribute the complete upstream server source tree.
- **Custom security changes only:** [custom-security.patch](custom-security.patch) contains the four added Java classes and the changes to the three existing configuration/build files, relative to the upstream base revision. It is not a standalone server.
- **Custom Java classes:** [security package](src/main/java/ca/uhn/fhir/jpa/starter/security/).
- **Contribution details:** [CONTRIBUTIONS.md](CONTRIBUTIONS.md).
- **Security tests and verification status:** [SECURITY_TESTS.md](SECURITY_TESTS.md).

## Technologies

| Technology | Purpose |
| --- | --- |
| HL7 FHIR R4 | Healthcare data exchange standard, Patient resources, security labels and AuditEvent |
| HAPI FHIR | Java FHIR server implementation and interceptor framework |
| Keycloak 26.8.2 | Identity management and signed JWT access tokens |
| OAuth 2.0 with PKCE (S256) | Authorization code exchange for a public client |
| Java and Maven | Security extensions and build management |
| Docker | Separate authorization and resource server containers |
| H2 | Embedded in-memory FHIR resource and audit storage |
| Postman | OAuth client and manual security testing |

## System architecture

```mermaid
flowchart LR
    P[Postman] -->|OAuth 2.0 + PKCE| K[Keycloak :8081]
    K -->|JWT access token| P
    P -->|Bearer JWT| H[HAPI FHIR :8080]
    H -->|JWKS public keys| K
    subgraph Resource server
      H --> J[JWT validation]
      J --> A[Authorization]
      A --> D[(H2: Patient records)]
      H -->|Completed request| E[Audit interceptor]
      E -->|Internal DAO write| F[(H2: AuditEvent)]
    end
```

The completion hook records request outcomes, including authentication and authorization failures. The two H2 boxes represent logical resource types in the same embedded database.

## Custom security implementation

| Java class | Responsibility |
| --- | --- |
| `JwtAuthenticationInterceptor.java` | Validates JWT signature, issuer, audience and time-based claims; stores the validated JWT in request context. |
| `PatientAuthorizationInterceptor.java` | Enforces role-based and attribute-based access, patient ownership, doctor assignments, confidentiality labels and a deny-by-default policy. Includes a dedicated AUDITOR policy. |
| `PatientDataSeeder.java` | Seeds two synthetic Patient resources with normal and restricted confidentiality labels. |
| `FhirAuditInterceptor.java` | Creates FHIR AuditEvent resources after REST request processing using trusted internal DAO writes. |

## Access control policy

| Request | Policy |
| --- | --- |
| `GET /fhir/metadata` | Public exception |
| Protected request without a valid JWT | Denied (401) |
| Patient reads own Patient resource | Allowed |
| Patient reads another patient's resource | Denied (403) |
| Doctor reads assigned normal record | Allowed |
| Doctor reads assigned restricted record | Allowed only with `RESTRICTED_READ` |
| Doctor reads unassigned record | Denied |
| Doctor reads record with missing or unsupported security labels | Denied by the label policy |
| Clinical users search or write resources | Denied |
| AUDITOR reads or performs a simple type search of AuditEvent | Allowed by the implemented policy; AuditEvent search reported successful in Postman |
| AUDITOR accesses Patient resources or writes AuditEvent | Denied by the implemented policy |
| Other unmatched requests | Denied by default |

Roles come from the JWT `realm_access.roles` claim. Patient access attributes are `patient_id` and `assigned_patients`. Security labels are stored in `Patient.meta.security` using the HL7 v3-Confidentiality code system: `N` (normal) and `R` (restricted). Labels classify records; the authorization interceptor enforces the policy.

## FHIR AuditEvent

The audit interceptor uses HAPI's `SERVER_PROCESSING_COMPLETED` pointcut. It records the timestamp, operation, HTTP outcome, validated subject and available username, and the target resource type/logical ID when available. Unverified callers are identified without trusting claims from invalid tokens. The audit resource stores the HTTP status in `outcomeDesc`; FHIR outcome codes are recorded separately.

Audit records are written to H2 through the internal DAO, not through an externally exposed write endpoint. The interceptor avoids storing the token, request body, query string or clinical record contents. Audit persistence errors are logged without changing an already completed response. Audit records are sensitive metadata and require access protection.

## Local setup

The prototype was developed on Windows with Docker Desktop, using a local Keycloak server and Postman. The following describes the project configuration; it is not a separately verified clean-install script.

### 1. Obtain the upstream server and apply the custom changes

Download `custom-security.patch` from this repository and save it outside the upstream checkout.

```bash
git clone https://github.com/hapifhir/hapi-fhir-jpaserver-starter.git
cd hapi-fhir-jpaserver-starter
git checkout -b fhir-security-custom 377e6eb
git apply --check /path/to/custom-security.patch
git apply /path/to/custom-security.patch
```

Replace `/path/to/custom-security.patch` with the actual downloaded file path. The patch already adds the Java classes; do not copy them a second time. This portfolio repository alone is not a buildable server.

### 2. Configure Keycloak

Run Keycloak `quay.io/keycloak/keycloak:26.8.2` locally on host port `8081` (container port `8080`). Create a local administrator using your own credentials; do not commit credentials to Git. In Keycloak, configure:

| Setting | Value |
| --- | --- |
| Realm | `fhir-security` |
| Client ID | `hapi-fhir` |
| Client authentication | Off (public client) |
| Standard flow | Enabled |
| PKCE method | S256 |
| Valid redirect URI | `https://oauth.pstmn.io/v1/browser-callback` |
| Realm roles | `PATIENT`, `DOCTOR`, `RESTRICTED_READ`, `AUDITOR` |
| JWT audience | `hapi-fhir` |
| Custom JWT claims | `patient_id`, `assigned_patients` |

Configure protocol mappers to include the patient attributes and required audience in access tokens. Ensure the default realm-role mapper provides `realm_access.roles`. If the doctor has multiple assignments, configure the claim as multivalued. Configure test users (all synthetic):

| User | Role | Attributes |
| --- | --- | --- |
| Alice | PATIENT | `patient_id=P101` |
| Bob | PATIENT | `patient_id=P102` |
| Doctor1 | DOCTOR | `assigned_patients=P101,P102` as two values; add/remove RESTRICTED_READ or assignments for test cases |
| auditor1 | AUDITOR | No clinical access attributes |

### 3. Build and start HAPI FHIR

```bash
docker build -t hapi-fhir-secure-audit-v2 .
docker run -d --name hapi-fhir-secure-audit-v2-run -p 127.0.0.1:8080:8080 hapi-fhir-secure-audit-v2
docker logs -f hapi-fhir-secure-audit-v2-run
```

Use a free host port 8080. The expected issuer is `http://localhost:8081/realms/fhir-security`; the HAPI container retrieves Keycloak public keys via `host.docker.internal:8081`. The supplied configuration is designed for Docker Desktop; other platforms may need host/network configuration changes. The seeder creates P101 and P102 at startup.

### 4. Configure Postman

- Authorization type: OAuth 2.0; grant type: Authorization Code (With PKCE); challenge method: SHA-256/S256.
- Authorization URL: `http://localhost:8081/realms/fhir-security/protocol/openid-connect/auth`.
- Access token URL: `http://localhost:8081/realms/fhir-security/protocol/openid-connect/token`.
- Client ID: `hapi-fhir`; public client, no client secret.
- Callback URL: `https://oauth.pstmn.io/v1/browser-callback`; authorize using browser.
- Request a new token for each test identity or after changing role/attribute assignments. Clear the previous Keycloak session when switching users.

Example requests:

```http
GET http://localhost:8080/fhir/metadata
GET http://localhost:8080/fhir/Patient/P101
GET http://localhost:8080/fhir/Patient/P102
GET http://localhost:8080/fhir/AuditEvent
```

For protected requests, select the appropriate access token. Do not publish or export live credentials or tokens.

## Testing and limitations

The initial version was manually tested in Postman using 16 selected access-control scenarios. Audit persistence was subsequently observed in server logs for HTTP 200 and 401 responses. The project author also reported successful completion of the audit tests, including authorized AuditEvent access using the AUDITOR role on audit-v2. See [SECURITY_TESTS.md](SECURITY_TESTS.md) for the distinction between observed log evidence and manually reported results.

This is an educational prototype using synthetic data, not a production-ready clinical server. HTTPS/TLS, durable and tamper-resistant audit storage, broader endpoint and resource coverage, audit retention, and comprehensive regression testing remain future work. H2 in-memory data is lost when the server restarts. The demonstrated controls concern the selected FHIR REST requests; other server interfaces and production-hardening requirements have not been comprehensively assessed.

## Attribution and license

Based on the [HAPI FHIR JPA Server Starter](https://github.com/hapifhir/hapi-fhir-jpaserver-starter). Upstream server code and dependencies are not original contributions of this project. The upstream license and copyright notices apply to upstream material, including context included in the patch. Preserve those notices when applying or redistributing the changes. See the upstream project for its documentation and license terms.

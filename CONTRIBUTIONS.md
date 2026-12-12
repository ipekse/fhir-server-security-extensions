# Custom contributions

**Project:** FHIR Server Security — Ipek Ozbilgic

## Base project

The server is based on [HAPI FHIR JPA Server Starter](https://github.com/hapifhir/hapi-fhir-jpaserver-starter), revision `377e6eb`. This portfolio repository contains only custom extensions and the patch against the upstream baseline, not the full server source or its Git history. The original FHIR REST implementation, JPA persistence infrastructure and interceptor framework are upstream work.

## Added Java classes

All four classes are in [`src/main/java/ca/uhn/fhir/jpa/starter/security/`](src/main/java/ca/uhn/fhir/jpa/starter/security/).

| File | Project-specific contribution |
| --- | --- |
| `JwtAuthenticationInterceptor.java` | JWT validation against Keycloak JWKS, issuer and audience; public metadata exception; validated JWT in request context. |
| `PatientAuthorizationInterceptor.java` | RBAC and ABAC policies, patient ownership, doctor assignments, confidentiality-label checks, restricted operation allowlist, deny-by-default and dedicated AUDITOR rules. |
| `PatientDataSeeder.java` | Synthetic P101 and P102 Patient resources with N and R security labels. |
| `FhirAuditInterceptor.java` | Completed-request auditing, FHIR AuditEvent creation and trusted internal persistence. |

## Modified upstream files

| File | Purpose of customization |
| --- | --- |
| `Dockerfile` | Project-specific build/deployment configuration. |
| `pom.xml` | Maven dependency/build configuration for the security extensions. |
| `application.yaml` | Registers the custom authentication, authorization and audit interceptors. |

Only the changes within these existing files are project-specific contributions, not their entire contents.

## Inspect or download the changes

- [Custom security patch](custom-security.patch): exact Git diff for the seven paths above against the upstream base revision.

To inspect the patch, open it in a text editor. To apply it to a clean upstream checkout, download the patch and run the following from the upstream repository:

```bash
git checkout -b fhir-security-custom 377e6eb
git apply --check /path/to/custom-security.patch
git apply /path/to/custom-security.patch
```

The patch is not a standalone application. Obtain the upstream server and apply the patch to create the full buildable source tree. No original upstream license notices should be removed.

package ca.uhn.fhir.jpa.starter.security;

import ca.uhn.fhir.interceptor.api.Hook;
import ca.uhn.fhir.interceptor.api.Interceptor;
import ca.uhn.fhir.interceptor.api.Pointcut;
import ca.uhn.fhir.jpa.api.dao.DaoRegistry;
import ca.uhn.fhir.rest.api.server.SystemRequestDetails;
import ca.uhn.fhir.rest.server.servlet.ServletRequestDetails;

import org.hl7.fhir.r4.model.AuditEvent;
import org.hl7.fhir.r4.model.Coding;
import org.hl7.fhir.r4.model.Identifier;
import org.hl7.fhir.r4.model.Reference;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.stereotype.Component;

import java.util.Date;

@Component
@Interceptor(order = 300)
public class FhirAuditInterceptor {

    private static final Logger LOG =
            LoggerFactory.getLogger(FhirAuditInterceptor.class);
    private static final String AUDITED =
            FhirAuditInterceptor.class.getName() + ".recorded";
    private static final String ISSUER =
            "http://localhost:8081/realms/fhir-security";

    private final DaoRegistry daoRegistry;

    public FhirAuditInterceptor(DaoRegistry daoRegistry) {
        this.daoRegistry = daoRegistry;
    }

    @Hook(Pointcut.SERVER_PROCESSING_COMPLETED)
    public void audit(ServletRequestDetails request) {

        // Only external servlet requests; no recursive internal audit writes.
        if (request == null || request.isSubRequest()
                || request.getServletResponse() == null) {
            return;
        }
        if (Boolean.TRUE.equals(request.getUserData().get(AUDITED))) {
            return;
        }
        request.getUserData().put(AUDITED, true);

        try {
            int status = request.getServletResponse().getStatus();
            String operation = request.getRestOperationType() == null
                    ? "UNKNOWN" : request.getRestOperationType().name();

            AuditEvent event = new AuditEvent();
            event.setType(new Coding()
                    .setSystem("http://terminology.hl7.org/CodeSystem/audit-event-type")
                    .setCode("rest")
                    .setDisplay("RESTful Operation"));
            event.setRecorded(new Date());
            event.setAction(actionFor(operation));
            event.setOutcome(status >= 200 && status < 300
                    ? AuditEvent.AuditEventOutcome._0
                    : status >= 500 ? AuditEvent.AuditEventOutcome._8
                    : AuditEvent.AuditEventOutcome._4);
            event.setOutcomeDesc("HTTP " + status + "; " + operation);

            // Use only identity from the previously validated JWT.
            Object token = request.getUserData().get(
                    JwtAuthenticationInterceptor.JWT_USER_DATA_KEY);
            AuditEvent.AuditEventAgentComponent agent = event.addAgent();
            agent.setRequestor(true);
            if (token instanceof Jwt jwt && jwt.getSubject() != null) {
                agent.setWho(new Reference().setIdentifier(new Identifier()
                        .setSystem(ISSUER).setValue(jwt.getSubject())));
                String username = jwt.getClaimAsString("preferred_username");
                if (username != null && !username.isBlank()) {
                    agent.setName(username);
                }
            } else {
                agent.setName("Unverified caller");
            }

            event.getSource().setObserver(new Reference().setIdentifier(
                    new Identifier().setSystem("urn:local:fhir-server")
                            .setValue("hapi-fhir-secure")));

            // Store only resource type and logical ID, never the request body,
            // query string, Authorization header or patient record content.
            // A name rather than a literal reference also permits auditing
            // denied attempts against nonexistent resources.
            String resource = request.getResourceName();
            if (resource != null && resource.matches("[A-Za-z][A-Za-z0-9]{0,63}")) {
                String id = request.getId() == null ? null : request.getId().getIdPart();
                String target = resource;
                if (id != null && id.matches("[A-Za-z0-9.-]{1,64}")) {
                    target += "/" + id;
                }
                event.addEntity().setName(target);
            }

            // Trusted, internal DAO operation; the public REST write policy
            // is not relaxed. SystemRequestDetails is already used by the seeder.
            var saved = daoRegistry.getResourceDao(AuditEvent.class)
                    .create(event, new SystemRequestDetails());
            LOG.info("AuditEvent stored: id={} operation={} HTTP={}",
                    saved.getId().getIdPart(), operation, status);
        } catch (RuntimeException e) {
            // Prototype policy: do not modify an already completed response.
            // Avoid logging exception contents that may contain sensitive data.
            LOG.error("AuditEvent persistence failed ({})", e.getClass().getSimpleName());
        }
    }

    private AuditEvent.AuditEventAction actionFor(String operation) {
        return switch (operation) {
            case "READ", "VREAD" -> AuditEvent.AuditEventAction.R;
            case "CREATE" -> AuditEvent.AuditEventAction.C;
            case "UPDATE", "PATCH" -> AuditEvent.AuditEventAction.U;
            case "DELETE" -> AuditEvent.AuditEventAction.D;
            default -> AuditEvent.AuditEventAction.E;
        };
    }
}

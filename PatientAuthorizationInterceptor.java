
package ca.uhn.fhir.jpa.starter.security;

import ca.uhn.fhir.interceptor.api.Interceptor;
import ca.uhn.fhir.rest.api.RestOperationTypeEnum;
import ca.uhn.fhir.rest.api.server.RequestDetails;
import ca.uhn.fhir.rest.api.server.SystemRequestDetails;
import ca.uhn.fhir.rest.server.interceptor.auth.AuthorizationInterceptor;
import ca.uhn.fhir.rest.server.interceptor.auth.IAuthRule;
import ca.uhn.fhir.rest.server.interceptor.auth.IAuthRuleTester;
import ca.uhn.fhir.rest.server.interceptor.auth.RuleBuilder;

import org.hl7.fhir.r4.model.AuditEvent;
import org.hl7.fhir.r4.model.IdType;
import org.hl7.fhir.r4.model.Patient;
import org.hl7.fhir.r4.model.Coding;
import org.springframework.security.oauth2.jwt.Jwt;

import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.HashSet;

@Interceptor(order = 200)
public class PatientAuthorizationInterceptor
        extends AuthorizationInterceptor {

    private static final String CONFIDENTIALITY_SYSTEM =
            "http://terminology.hl7.org/CodeSystem/v3-Confidentiality";

    @Override
    public List<IAuthRule> buildRuleList(
            RequestDetails requestDetails) {

        // Internal server operations
        if (requestDetails instanceof SystemRequestDetails) {
            return new RuleBuilder()
                    .allowAll()
                    .build();
        }

        // Public metadata endpoint
        if (requestDetails.getRestOperationType()
                == RestOperationTypeEnum.METADATA) {
            return new RuleBuilder()
                    .allow()
                    .metadata()
                    .andThen()
                    .denyAll()
                    .build();
        }

        // Retrieve the validated JWT
        Object jwtObject = requestDetails.getUserData().get(
                JwtAuthenticationInterceptor.JWT_USER_DATA_KEY
        );

        if (!(jwtObject instanceof Jwt jwt)) {
            return new RuleBuilder()
                    .denyAll()
                    .build();
        }

        Set<String> roles = getRoles(jwt);

        // AUDITOR: dedicated, read-only access to audit records.
        // Keep the search surface narrow: no chained searches, includes,
        // history, writes, or searches on other resource types.
        if (roles.contains("AUDITOR")) {
            RestOperationTypeEnum operation = requestDetails.getRestOperationType();
            boolean auditRead = RestOperationTypeEnum.READ.equals(operation);
            boolean auditSearch = RestOperationTypeEnum.SEARCH_TYPE.equals(operation)
                    && requestDetails.getParameters().keySet().stream()
                            .allMatch("_count"::equals);

            if ("AuditEvent".equals(requestDetails.getResourceName())
                    && (auditRead || auditSearch)) {
                return new RuleBuilder()
                        .allow()
                        .read()
                        .resourcesOfType(AuditEvent.class)
                        .withAnyId()
                        .andThen()
                        .denyAll()
                        .build();
            }

            // AUDITOR is a separate role, not a clinical access role.
            return new RuleBuilder().denyAll().build();
        }

        // Limit the prototype to direct Patient reads
        if (requestDetails.getRestOperationType()
                != RestOperationTypeEnum.READ
                || !"Patient".equals(requestDetails.getResourceName())) {
            return new RuleBuilder()
                    .denyAll()
                    .build();
        }

        RuleBuilder rules = new RuleBuilder();

        // PATIENT-LEVEL AUTHORIZATION
        if (roles.contains("PATIENT")) {

            String patientId =
                    getStringClaim(jwt, "patient_id");

            if (patientId != null) {
                addPatientReadRule(rules, patientId);
            }
        }

        // DOCTOR AUTHORIZATION
        if (roles.contains("DOCTOR")) {

            List<String> assignedPatients =
                    getStringListClaim(
                            jwt,
                            "assigned_patients"
                    );

            boolean restrictedRead =
                    roles.contains("RESTRICTED_READ");

            for (String patientId : assignedPatients) {
                addDoctorReadRule(
                        rules,
                        patientId,
                        restrictedRead
                );
            }
        }

        // Deny by default
        rules.denyAll();

        return rules.build();
    }

    // Patients can read their own Patient resource
    private void addPatientReadRule(
            RuleBuilder rules,
            String patientId) {

        IdType patient =
                new IdType("Patient", patientId);

        rules.allow()
                .read()
                .allResources()
                .inCompartment("Patient", patient)
                .andThen();
    }

    // Doctors must satisfy assignment and label policies
    private void addDoctorReadRule(
            RuleBuilder rules,
            String patientId,
            boolean restrictedRead) {

        IdType patient =
                new IdType("Patient", patientId);

        rules.allow()
                .read()
                .allResources()
                .inCompartment("Patient", patient)
                .withTester(new IAuthRuleTester() {

                    @Override
                    public boolean matchesOutput(
                            IAuthRuleTester.RuleTestRequest request) {

                        if (!(request.resource instanceof Patient resource)) {
                            return false;
                        }

                        return isLabelAccessAllowed(
                                resource,
                                restrictedRead
                        );
                    }
                })
                .andThen();
    }

    // FHIR SECURITY LABEL POLICY
    private boolean isLabelAccessAllowed(
            Patient resource,
            boolean restrictedRead) {

        List<Coding> labels =
                resource.getMeta().getSecurity();

        // Missing classification: deny access
        if (labels.isEmpty()) {
            return false;
        }

        for (Coding label : labels) {

            if (!CONFIDENTIALITY_SYSTEM.equals(
                    label.getSystem())) {
                return false;
            }

            String code = label.getCode();

            // Normal confidentiality
            if ("N".equals(code)) {
                continue;
            }

            // Restricted confidentiality
            if ("R".equals(code) && restrictedRead) {
                continue;
            }

            // Unsupported label or insufficient permission
            return false;
        }

        return true;
    }

    // Extract realm roles from JWT
    private Set<String> getRoles(Jwt jwt) {

        Set<String> roles = new HashSet<>();

        Object realmAccessObject =
                jwt.getClaim("realm_access");

        if (!(realmAccessObject instanceof Map<?, ?> realmAccess)) {
            return roles;
        }

        Object rolesObject =
                realmAccess.get("roles");

        if (rolesObject instanceof Collection<?> collection) {
            for (Object role : collection) {
                if (role != null) {
                    roles.add(role.toString());
                }
            }
        }

        return roles;
    }

    // Extract a single-value JWT claim
    private String getStringClaim(
            Jwt jwt,
            String claimName) {

        Object value = jwt.getClaim(claimName);

        if (value == null) {
            return null;
        }

        String result = value.toString().trim();

        return result.isEmpty() ? null : result;
    }

    // Extract multi-value JWT claims
    private List<String> getStringListClaim(
            Jwt jwt,
            String claimName) {

        Object value = jwt.getClaim(claimName);

        List<String> result = new ArrayList<>();

        if (value instanceof Collection<?> collection) {

            for (Object item : collection) {

                if (item != null) {

                    String patientId =
                            item.toString().trim();

                    if (!patientId.isEmpty()) {
                        result.add(patientId);
                    }
                }
            }

        } else if (value != null) {

            String patientId =
                    value.toString().trim();

            if (!patientId.isEmpty()) {
                result.add(patientId);
            }
        }

        return result;
    }
}

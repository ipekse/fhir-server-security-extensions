package ca.uhn.fhir.jpa.starter.security;

import ca.uhn.fhir.interceptor.api.Hook;
import ca.uhn.fhir.interceptor.api.Interceptor;
import ca.uhn.fhir.interceptor.api.Pointcut;
import ca.uhn.fhir.rest.api.RestOperationTypeEnum;
import ca.uhn.fhir.rest.api.server.RequestDetails;
import ca.uhn.fhir.rest.server.exceptions.AuthenticationException;

import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtException;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;

@Interceptor(order = 50)
public class JwtAuthenticationInterceptor {

    public static final String JWT_USER_DATA_KEY = "validatedJwt";

    private static final String EXPECTED_ISSUER =
            "http://localhost:8081/realms/fhir-security";

    private static final String EXPECTED_AUDIENCE =
            "hapi-fhir";

    /*
     * HAPI will run inside Docker.
     * From inside the HAPI container, Keycloak running on the Windows host
     * is reached using host.docker.internal.
     */
    private static final String JWK_SET_URI =
            "http://host.docker.internal:8081/realms/fhir-security/protocol/openid-connect/certs";

    private final NimbusJwtDecoder jwtDecoder;

    public JwtAuthenticationInterceptor() {

        jwtDecoder = NimbusJwtDecoder
                .withJwkSetUri(JWK_SET_URI)
                .build();

        OAuth2TokenValidator<Jwt> issuerValidator =
                JwtValidators.createDefaultWithIssuer(EXPECTED_ISSUER);

        OAuth2TokenValidator<Jwt> audienceValidator = jwt -> {

            if (jwt.getAudience().contains(EXPECTED_AUDIENCE)) {
                return OAuth2TokenValidatorResult.success();
            }

            OAuth2Error error = new OAuth2Error(
                    "invalid_token",
                    "Required audience hapi-fhir is missing",
                    null
            );

            return OAuth2TokenValidatorResult.failure(error);
        };

        jwtDecoder.setJwtValidator(
                new DelegatingOAuth2TokenValidator<>(
                        issuerValidator,
                        audienceValidator
                )
        );
    }

    @Hook(Pointcut.SERVER_INCOMING_REQUEST_PRE_HANDLED)
    public void authenticate(
            RestOperationTypeEnum operation,
            RequestDetails requestDetails) {

        /*
         * Keep /metadata public.
         */
        if (RestOperationTypeEnum.METADATA.equals(operation)) {
            return;
        }

        String authorization =
                requestDetails.getHeader("Authorization");

        if (authorization == null ||
                !authorization.startsWith("Bearer ")) {

            throw new AuthenticationException(
                    "Missing Bearer access token"
            );
        }

        String token =
                authorization.substring(7).trim();

        try {

            Jwt jwt = jwtDecoder.decode(token);

            /*
             * Store the verified JWT so that the authorization interceptor
             * can use patient_id, assigned_patients and roles later.
             */
            requestDetails.getUserData().put(
                    JWT_USER_DATA_KEY,
                    jwt
            );

        } catch (JwtException e) {

            throw new AuthenticationException(
                    "Invalid or expired access token"
            );
        }
    }
}
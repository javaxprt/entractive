package com.entractive.rs;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api")
public class ResourceController {

    private final String requiredRole;

    ResourceController(@Value("${app.auth.required-role}") String requiredRole) {
        this.requiredRole = requiredRole;
    }

    /**
     * FR-8: any validly-authenticated caller gets the payload. Reaching this
     * method already means the JWT passed signature, issuer, expiry and audience
     * checks — anything else was rejected with 401 by the filter chain (FR-6).
     */
    @GetMapping("/resource")
    public Map<String, Object> resource(@AuthenticationPrincipal Jwt jwt) {
        return Map.of(
                "message", "Protected payload served from the Spring Boot resource server",
                "servedAt", Instant.now().toString(),
                "subject", String.valueOf(jwt.getClaimAsString("sub")),
                "preferredUsername", String.valueOf(jwt.getClaimAsString("preferred_username")),
                "name", String.valueOf(jwt.getClaimAsString("name")),
                "scopes", nullSafe(jwt.getClaimAsStringList("scp")),
                "roles", nullSafe(jwt.getClaimAsStringList("roles")),
                "audience", nullSafe(jwt.getAudience()),
                "expiresAt", String.valueOf(jwt.getExpiresAt()));
    }

    /**
     * FR-7: role-gated. A valid token that lacks the configured app role is
     * authenticated but not authorized, so Spring returns 403 — not 401.
     */
    @GetMapping("/admin")
    @PreAuthorize("hasRole(@resourceController.requiredRole)")
    public Map<String, Object> admin(@AuthenticationPrincipal Jwt jwt) {
        return Map.of(
                "message", "Role-gated payload — your token carried the required app role",
                "requiredRole", requiredRole,
                "roles", nullSafe(jwt.getClaimAsStringList("roles")),
                "servedAt", Instant.now().toString());
    }

    /**
     * Who the resource server thinks the caller is, after validation and after
     * the claim-to-authority mapping in SecurityConfig. `authorities` is what
     * @PreAuthorize actually evaluates, so a role that is in `roles` but missing
     * from `authorities` points at the converter, not at Entra ID.
     */
    @GetMapping("/me")
    public Map<String, Object> me(@AuthenticationPrincipal Jwt jwt, Authentication authentication) {
        List<String> authorities = authentication.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority).sorted().toList();
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("principal", authentication.getName());
        body.put("name", String.valueOf(jwt.getClaimAsString("name")));
        body.put("preferredUsername", String.valueOf(jwt.getClaimAsString("preferred_username")));
        body.put("roles", nullSafe(jwt.getClaimAsStringList("roles")));
        body.put("scopes", authorities.stream()
                .filter(a -> a.startsWith("SCOPE_")).map(a -> a.substring("SCOPE_".length())).toList());
        body.put("authorities", authorities);
        body.put("audience", nullSafe(jwt.getAudience()));
        body.put("issuer", String.valueOf(jwt.getIssuer()));
        body.put("expiresAt", String.valueOf(jwt.getExpiresAt()));
        return body;
    }

    /** Referenced by the @PreAuthorize expression above. */
    public String getRequiredRole() {
        return requiredRole;
    }

    private static List<String> nullSafe(List<String> in) {
        return in == null ? List.of() : in;
    }
}

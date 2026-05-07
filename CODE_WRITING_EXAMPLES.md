# SAML SSO Interview - Code Writing Guide

## Scenario 1: "Write the JWT Token Validation Code"

**Interviewer might ask**: "Can you write the code that validates a JWT token and extracts claims?"

```java
// Complete implementation you should be able to write

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import io.jsonwebtoken.SignatureException;
import io.jsonwebtoken.ExpiredJwtException;
import org.springframework.stereotype.Service;
import java.nio.charset.StandardCharsets;

@Service
public class JwtService {
    
    private final String jwtSecret = "your_strong_secret_key_at_least_32_chars_long";
    
    /**
     * Validates JWT token and extracts claims
     * 
     * Steps:
     * 1. Create parser with signing key
     * 2. Parse token (validates signature automatically)
     * 3. Extract claims (validates expiration automatically)
     * 4. Handle exceptions for different failure modes
     */
    public Claims validateToken(String token) {
        try {
            // Step 1: Create HMAC-SHA256 key from secret
            var signingKey = Keys.hmacShaKeyFor(
                jwtSecret.getBytes(StandardCharsets.UTF_8)
            );
            
            // Step 2: Build JWT parser
            // parseClaimsJws() performs:
            // - Splits token into 3 parts
            // - Base64 decodes header and payload
            // - Re-computes signature
            // - Compares signatures
            // - Validates expiration
            var parser = Jwts.parserBuilder()
                .setSigningKey(signingKey)
                .build();
            
            // Step 3: Parse and validate
            Claims claims = parser
                .parseClaimsJws(token)    // Throws if signature invalid or expired
                .getBody();
            
            return claims;
            
        } catch (SignatureException e) {
            // Token signature doesn't match (tampered or wrong key)
            System.err.println("Invalid signature: " + e.getMessage());
            throw new RuntimeException("Token signature validation failed", e);
            
        } catch (ExpiredJwtException e) {
            // Token exp claim is in the past
            System.err.println("Token expired: " + e.getMessage());
            throw new RuntimeException("Token has expired", e);
            
        } catch (Exception e) {
            // Other validation errors (malformed, invalid claims, etc)
            System.err.println("Token validation failed: " + e.getMessage());
            throw new RuntimeException("Token validation failed", e);
        }
    }
    
    /**
     * Extract specific claim from token
     */
    public String getClaimFromToken(String token, String claimName) {
        Claims claims = validateToken(token);
        return claims.get(claimName, String.class);
    }
    
    /**
     * Check if token is expired
     */
    public boolean isTokenExpired(String token) {
        try {
            Claims claims = validateToken(token);
            // If no exception thrown, token not expired
            return false;
        } catch (ExpiredJwtException e) {
            return true;
        }
    }
}

// Usage Example:
// ──────────────
// JwtService jwtService = new JwtService();
// 
// String token = "eyJhbGciOiJIUzI1NiJ9...";
// 
// try {
//     Claims claims = jwtService.validateToken(token);
//     String userEmail = claims.getSubject();  // Gets "sub" claim
//     String issuer = claims.getIssuer();      // Gets "iss" claim
//     
//     System.out.println("User: " + userEmail);
//     System.out.println("Issuer: " + issuer);
// } catch (RuntimeException e) {
//     System.out.println("Invalid token: " + e.getMessage());
// }
```

**Interview talking points**:
1. Explain what `parseClaimsJws()` does differently from `parseClaims()`
2. Explain the three different exceptions and what causes each
3. Explain why you use StandardCharsets.UTF_8
4. Explain what HMAC-SHA256 does

---

## Scenario 2: "Write JWT Token Generation Code"

**Interviewer might ask**: "Write the code to generate a JWT token from an authenticated user"

```java
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;
import io.jsonwebtoken.security.Keys;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Service;
import java.nio.charset.StandardCharsets;
import java.util.Date;

@Service
public class JwtService {
    
    private final String jwtSecret = "your_strong_secret_key_at_least_32_chars_long";
    private final long jwtExpiration = 86400000;  // 24 hours in milliseconds
    
    /**
     * Generates JWT token from authenticated user
     * 
     * Steps:
     * 1. Extract username from Authentication object
     * 2. Build JWT with claims
     * 3. Sign with HMAC-SHA256
     * 4. Compact to string format
     */
    public String generateJwtToken(Authentication authentication) {
        // Step 1: Get authenticated user's name
        String username = authentication.getName();
        // Example: "user@example.com" (from SAML principal)
        
        // Step 2: Build JWT
        return Jwts.builder()
            // Standard claims
            .setSubject(username)  // "sub" claim - identifies the user
            .setIssuedAt(new Date())  // "iat" claim - when token was issued
            .setExpiration(new Date(System.currentTimeMillis() + jwtExpiration))
            // "exp" claim - when token expires
            
            // Custom claims for Kong
            .claim("iss", "shared-key")  // CRITICAL: Issuer claim
            // Must match Kong's key_claim_name in JWT plugin config
            // If this doesn't match, Kong will reject the token
            
            // Additional claims from user context
            .claim("email", username)
            .claim("name", username)
            
            // Other possible claims you might add:
            // .claim("role", "USER")  // For authorization
            // .claim("scope", "read write")  // For OAuth scopes
            
            // Step 3: Sign the token
            .signWith(
                Keys.hmacShaKeyFor(jwtSecret.getBytes(StandardCharsets.UTF_8)),
                SignatureAlgorithm.HS256  // HMAC-SHA256 algorithm
            )
            
            // Step 4: Convert to string
            .compact();
            
            // Result: "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyQGV4YW1wbGUuY29tIiwi..."
    }
    
    /**
     * Alternative: Generate JWT with custom claims map
     */
    public String generateJwtTokenWithClaims(
            Authentication authentication,
            Map<String, Object> additionalClaims) {
        
        String username = authentication.getName();
        Date now = new Date();
        Date expiryDate = new Date(now.getTime() + jwtExpiration);
        
        var claims = Jwts.builder()
            .setSubject(username)
            .setIssuedAt(now)
            .setExpiration(expiryDate)
            .claim("iss", "shared-key");
        
        // Add additional claims if provided
        if (additionalClaims != null) {
            additionalClaims.forEach(claims::claim);
        }
        
        return claims
            .signWith(
                Keys.hmacShaKeyFor(jwtSecret.getBytes(StandardCharsets.UTF_8)),
                SignatureAlgorithm.HS256
            )
            .compact();
    }
    
    /**
     * Generate refresh token (longer expiration)
     */
    public String generateRefreshToken(String username) {
        long refreshExpiration = 604800000;  // 7 days
        
        return Jwts.builder()
            .setSubject(username)
            .setIssuedAt(new Date())
            .setExpiration(new Date(System.currentTimeMillis() + refreshExpiration))
            .claim("iss", "shared-key")
            .claim("type", "refresh")  // Mark as refresh token
            .signWith(
                Keys.hmacShaKeyFor(jwtSecret.getBytes(StandardCharsets.UTF_8)),
                SignatureAlgorithm.HS256
            )
            .compact();
    }
}

// Usage in success handler:
// ────────────────────────────
// @Override
// public void onAuthenticationSuccess(
//     HttpServletRequest request,
//     HttpServletResponse response,
//     Authentication authentication) throws IOException {
//
//     String token = jwtService.generateJwtToken(authentication);
//     // token is now: "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyQGV4YW1wbGUuY29tIiwi..."
//     
//     response.sendRedirect("http://localhost:8000/?token=" + token);
// }
```

**Interview talking points**:
1. Explain why "iss" claim must match Kong configuration
2. Explain what StandardCharsets.UTF_8 does
3. Explain why you convert to milliseconds (86400000 = 24 * 60 * 60 * 1000)
4. Explain the difference between access token and refresh token
5. Explain what signWith() does

---

## Scenario 3: "Write SAML Signature Validation Code"

**Interviewer might ask**: "How would you extract and validate the SAML certificate from metadata?"

```java
import org.springframework.core.io.ClassPathResource;
import org.springframework.core.io.Resource;
import org.springframework.security.saml2.core.Saml2X509Credential;
import org.w3c.dom.Document;
import org.w3c.dom.NodeList;

import javax.xml.parsers.DocumentBuilderFactory;
import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;

public class SamlSecurityConfig {
    
    /**
     * Extracts Google's X509 certificate from SAML metadata XML
     * This certificate is used to verify SAML response signatures
     * 
     * Security considerations:
     * - Prevents XXE (XML External Entity) attacks
     * - Validates only authorized certificate format
     * - Used only for signature verification
     */
    private Saml2X509Credential getGoogleCertificateFromMetadata() throws Exception {
        
        // Step 1: Load metadata XML from classpath
        // File location: src/main/resources/saml/GoogleIDPMetadata.xml
        Resource metadataResource = new ClassPathResource("saml/GoogleIDPMetadata.xml");
        
        // Step 2: Configure XML parser with security hardening
        DocumentBuilderFactory dbFactory = DocumentBuilderFactory.newInstance();
        
        // XXE (XML External Entity) Attack Prevention
        // ═════════════════════════════════════════════
        // XXE attack example:
        // <!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
        // This would read server files and include them in XML
        
        // Disable DOCTYPE declarations (prevents entity expansion)
        dbFactory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        
        // Disable external general entities (prevents file inclusion)
        dbFactory.setFeature("http://xml.org/sax/features/external-general-entities", false);
        
        // Disable external parameter entities
        dbFactory.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
        
        // Step 3: Parse metadata XML
        Document doc = dbFactory.newDocumentBuilder()
            .parse(metadataResource.getInputStream());
        
        // Normalize whitespace
        doc.getDocumentElement().normalize();
        
        // Step 4: Navigate XML to find certificate
        // Structure:
        // <EntityDescriptor>
        //   <IDPSSODescriptor>
        //     <KeyDescriptor use="signing">
        //       <KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#">
        //         <X509Data>
        //           <ds:X509Certificate>
        //             [BASE64 ENCODED CERTIFICATE]
        //           </ds:X509Certificate>
        //         </X509Data>
        //       </KeyInfo>
        //     </KeyDescriptor>
        //   </IDPSSODescriptor>
        // </EntityDescriptor>
        
        NodeList certList = doc.getElementsByTagName("ds:X509Certificate");
        
        if (certList.getLength() == 0) {
            throw new Exception("No X509Certificate found in metadata");
        }
        
        // Extract certificate content (Base64 encoded)
        String certContent = certList.item(0).getTextContent();
        
        // Step 5: Format certificate with PEM headers/footers
        // PEM (Privacy Enhanced Mail) format required by Java:
        // -----BEGIN CERTIFICATE-----
        // BASE64_DATA_HERE
        // -----END CERTIFICATE-----
        
        String formattedCert = "-----BEGIN CERTIFICATE-----\n" +
                              certContent +
                              "\n-----END CERTIFICATE-----";
        
        // Step 6: Parse certificate
        CertificateFactory factory = CertificateFactory.getInstance("X.509");
        
        X509Certificate certificate = (X509Certificate) factory.generateCertificate(
            new ByteArrayInputStream(formattedCert.getBytes(StandardCharsets.UTF_8))
        );
        
        // Step 7: Return Spring Security credential
        // This credential will be used by OpenSaml4AuthenticationProvider
        // to verify SAML response signatures
        return Saml2X509Credential.verification(certificate);
        
        // ═════════════════════════════════════════════════════════════
        // Why this matters:
        // - Google signs every SAML response with their private key
        // - We have Google's public X509 certificate
        // - When SAML response arrives, we verify:
        //   HMAC(response_data) using public certificate == signed_value
        // - Only Google with their private key can create valid signatures
        // - This prevents attacker from forging SAML responses
    }
    
    // In context: How certificate is used
    // ───────────────────────────────────
    
    @Bean
    public RelyingPartyRegistrationRepository relyingPartyRegistrationRepository() 
            throws Exception {
        
        // Get certificate
        Saml2X509Credential verificationCredential = getGoogleCertificateFromMetadata();
        
        // Register with Spring Security
        RelyingPartyRegistration registration = RelyingPartyRegistration
            .withRegistrationId("google")
            .entityId(entityId)
            .assertionConsumerServiceLocation(acsUrl)
            .assertingPartyDetails(party -> party
                .entityId(idpEntityId)
                .singleSignOnServiceLocation(idpSsoUrl)
                .wantAuthnRequestsSigned(false)
                .verificationX509Credentials(c -> c.add(verificationCredential))
                // ↑ Use certificate here for verification
            )
            .build();
        
        return new InMemoryRelyingPartyRegistrationRepository(registration);
    }
}

// How verification happens automatically:
// ───────────────────────────────────────
// 1. SAML response arrives: <samlp:Response>...<ds:Signature>VALUE</ds:Signature>...</samlp:Response>
// 2. Spring extracts signature: ds:Signature/ds:SignatureValue
// 3. Spring recalculates: Sign(response_data) using X509Certificate
// 4. Spring compares: recalculated == provided signature
// 5. If match → authentication succeeds
// 6. If mismatch → throw AuthenticationException (403)
```

**Interview talking points**:
1. Explain XXE attacks and how your code prevents them
2. Explain what X509Certificate is and why you need it
3. Explain the PEM format and why it's needed
4. Explain the verification process at high level
5. Explain what happens if signature verification fails

---

## Scenario 4: "Write CORS Configuration Code"

**Interviewer might ask**: "What's wrong with the current CORS config and how would you fix it?"

```java
// ❌ CURRENT (INCORRECT) CORS CONFIGURATION
// ═══════════════════════════════════════════

@Configuration
public class CorsConfig {
    
    @Bean
    public WebMvcConfigurer corsConfigurer() {
        return new WebMvcConfigurer() {
            @Override
            public void addCorsMappings(CorsRegistry registry) {
                registry.addMapping("/**")
                    .allowedOriginPatterns("*")  // ❌ CRITICAL ISSUE: Wildcard!
                    .allowedMethods("*")
                    .allowedHeaders("*")
                    .exposedHeaders("*")
                    .allowCredentials(true);      // ❌ CRITICAL ISSUE: With credentials!
            }
        };
    }
}

// ═════════════════════════════════════════════════════════════════════
// WHY THIS IS DANGEROUS:
// ═════════════════════════════════════════════════════════════════════
// 
// CORS Spec Rule: Cannot use both wildcard origins AND allowCredentials(true)
// 
// Vulnerability: CSRF (Cross-Site Request Forgery) Attack
// 
// Scenario:
// ─────────
// 1. User logs into your app (localhost:3000)
// 2. Token set in HTTP cookie (access_token=eyJ...)
// 3. User visits attacker.com in another tab
// 4. attacker.com has JavaScript:
//    fetch('http://localhost:8000/api/userinfo', { credentials: 'include' })
// 5. Browser sends request to YOUR server WITH the access_token cookie
//    (because of the wildcard CORS + allowCredentials(true))
// 6. Your server processes request (attacker is authenticated as user)
// 7. Attacker receives user's private information
// 
// Root cause: Browser blindly includes cookies on all cross-origin requests
//             when allowCredentials(true) is set
// 
// With wildcard: You're saying "allow credentials from ANYONE"
// This violates the security model.


// ✅ FIXED CORS CONFIGURATION #1: Explicit Origins
// ═════════════════════════════════════════════════

@Configuration
public class CorsConfig {
    
    @Bean
    public WebMvcConfigurer corsConfigurer() {
        return new WebMvcConfigurer() {
            @Override
            public void addCorsMappings(CorsRegistry registry) {
                registry.addMapping("/**")
                    // ✓ SPECIFY explicit origins instead of wildcard
                    .allowedOrigins(
                        "http://localhost:3000",      // React app 1
                        "http://localhost:3001",      // React app 2
                        "http://localhost:8000",      // Kong gateway
                        "https://overseas-juice-helping-dividend.trycloudflare.com"  // Production
                    )
                    // Only allow necessary methods
                    .allowedMethods("GET", "POST", "PUT", "DELETE", "OPTIONS")
                    // Only allow necessary headers
                    .allowedHeaders("Content-Type", "Authorization")
                    // Expose only necessary headers
                    .exposedHeaders("Authorization", "Set-Cookie")
                    // ✓ Safe now: specific origins + credentials
                    .allowCredentials(true)
                    .maxAge(3600);  // Cache preflight response for 1 hour
            }
        };
    }
    
    @Bean
    public CorsFilter corsFilter() {
        CorsConfiguration config = new CorsConfiguration();
        
        // Match the configurer above
        config.setAllowedOriginPatterns("http://localhost:3000", "http://localhost:3001");
        config.setAllowedMethods("GET", "POST", "PUT", "DELETE", "OPTIONS");
        config.setAllowedHeaders("Content-Type", "Authorization");
        config.setExposedHeaders("Authorization", "Set-Cookie");
        config.setAllowCredentials(true);
        config.setMaxAge(3600L);
        
        UrlBasedCorsConfigurationSource source = new UrlBasedCorsConfigurationSource();
        source.registerCorsConfiguration("/**", config);
        return new CorsFilter(source);
    }
}

// ═════════════════════════════════════════════════════════════════════
// Benefits of this approach:
// ─────────────────────────
// ✓ Whitelist approach (explicit trust)
// ✓ CSRF attack prevented (attacker.com not in list)
// ✓ Only trusted origins can send credentials
// ✓ Browser enforces this automatically


// ✅ ALTERNATIVE: If you need dynamic origins
// ═════════════════════════════════════════════

@Configuration
public class CorsConfig {
    
    @Value("${cors.allowed-origins}")
    private String allowedOrigins;  // From application.properties
    
    @Bean
    public WebMvcConfigurer corsConfigurer() {
        return new WebMvcConfigurer() {
            @Override
            public void addCorsMappings(CorsRegistry registry) {
                String[] origins = allowedOrigins.split(",");
                
                registry.addMapping("/**")
                    .allowedOrigins(origins)
                    .allowedMethods("GET", "POST", "PUT", "DELETE", "OPTIONS")
                    .allowedHeaders("Content-Type", "Authorization")
                    .allowCredentials(true)
                    .maxAge(3600);
            }
        };
    }
}

// application.properties:
// ──────────────────────
// cors.allowed-origins=http://localhost:3000,http://localhost:3001,https://production.com


// ✅ ALTERNATIVE: If you must allow all origins but NO credentials
// ════════════════════════════════════════════════════════════════

@Configuration
public class CorsConfig {
    
    @Bean
    public WebMvcConfigurer corsConfigurer() {
        return new WebMvcConfigurer() {
            @Override
            public void addCorsMappings(CorsRegistry registry) {
                registry.addMapping("/**")
                    .allowedOriginPatterns("*")  // Wildcard is OK if no credentials
                    .allowedMethods("*")
                    .allowedHeaders("*")
                    .allowCredentials(false)     // ✓ Must be false with wildcard
                    .maxAge(3600);
            }
        };
    }
}

// This works because:
// - No cookies sent (allowCredentials=false)
// - No authentication headers sent
// - Attacker cannot access protected resources
// - But still allows CORS for public APIs
```

**Interview talking points**:
1. Explain CORS and why it exists
2. Explain the wildcard + credentials violation
3. Explain how CSRF attack works with this config
4. Explain why explicit origins are better
5. Explain tradeoff between security and flexibility

---

## Scenario 5: "Write Session Fixation Prevention Code"

**Interviewer might ask**: "How do you prevent session fixation attacks?"

```java
import org.springframework.context.annotation.Bean;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;

@Configuration
@EnableWebSecurity
public class SamlSecurityConfig {
    
    /**
     * Session fixation attack prevention
     * 
     * Attack Scenario:
     * ───────────────
     * 1. Attacker creates legitimate session: sends user link with ?jsessionid=ATTACKER_ID
     * 2. User clicks link, gets ATTACKER_ID as session
     * 3. User logs in with ATTACKER_ID
     * 4. Attacker now has valid authenticated session (ATTACKER_ID)
     * 5. Attacker can access user's account
     * 
     * Prevention:
     * ──────────
     * After authentication succeeds, create NEW session ID
     * Old session (ATTACKER_ID) becomes useless
     */
    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        http
            // Configure session management
            .sessionManagement(session -> session
                // Policy 1: Always create session after authentication
                .sessionCreationPolicy(SessionCreationPolicy.ALWAYS)
                
                // Policy 2: Migrate session ID after authentication
                // CRITICAL FOR SECURITY
                .sessionFixation()
                    .migrateSession()  // Create new session ID after login
                    // Other options:
                    // .none()          - Don't migrate (INSECURE)
                    // .newSession()    - Create new session, lose previous attributes
                    // .migrateSession() - Create new session, preserve attributes (BEST)
            )
            
            // SAML authentication configuration
            .saml2Login(saml2 -> saml2
                .loginPage("/auth")
                .defaultSuccessUrl("/token", true)
                .successHandler(customSamlAuthenticationSuccessHandler)
                .loginProcessingUrl("/login/saml2/sso/google")
            )
            
            // Logout configuration
            .logout(logout -> logout
                .logoutRequestMatcher(new AntPathRequestMatcher("/logout"))
                .logoutSuccessUrl("/")
                // Invalidate session when logging out
                .invalidateHttpSession(true)  // Destroy session on server
                .clearAuthentication(true)     // Clear security context
                // Additional session security
                .deleteCookies("JSESSIONID")   // Delete session cookie
            );
        
        return http.build();
    }
    
    /**
     * Detailed explanation of session fixation prevention
     */
    public void explainSessionFixationPrevention() {
        /*
         * How Spring implements migrateSession():
         * 
         * BEFORE AUTHENTICATION:
         * ════════════════════════
         * Browser              Server
         *   │                    │
         *   ├─ GET /auth ────→   │
         *   │                    │ Creates session (if doesn't exist)
         *   ←─ Set-Cookie: JSESSIONID=ATTACKER_ID ──┤
         *   │                    │
         *   └─ POST SAML         │
         *      with ATTACKER_ID  │
         *
         * SAML VALIDATION:
         * ════════════════════════
         * Server validates SAML response
         * Authentication object created
         * Success handler called
         *
         * SESSION MIGRATION (In success handler):
         * ════════════════════════════════════════
         * Server detects authentication success
         * Creates NEW session ID: NEW_SESSION_ID
         * Migrates session attributes from ATTACKER_ID to NEW_SESSION_ID
         * Invalidates old session (ATTACKER_ID)
         * Returns new session ID to client
         *
         * AFTER AUTHENTICATION:
         * ════════════════════════
         * Browser              Server
         *   │                    │
         *   ←─ Set-Cookie: JSESSIONID=NEW_SESSION_ID ──┤
         *   │  Redirect to /token?token=eyJ...         │
         *   │                    │
         *   │  (Old ATTACKER_ID session now invalid)
         *
         * SUBSEQUENT REQUESTS:
         * ════════════════════════
         * Browser              Server
         *   │                    │
         *   ├─ GET /api/user    │
         *      with NEW_SESSION_ID
         *   │                    │ Finds NEW_SESSION_ID in session store
         *   │                    │ Confirms user is authenticated
         *   ←─ 200 OK ──────────┤
         *   │                    │
         *
         * ATTACKER'S ATTEMPT (With old session):
         * ════════════════════════════════════════
         * Attacker tries:
         *   ├─ GET /api/user
         *      with ATTACKER_ID (old)
         *   │
         * Server response:
         *   ← 401 Unauthorized (session not found)
         * 
         * Even if attacker visits same site, ATTACKER_ID is invalid!
         * 
         * Why? Session store shows:
         *   ATTACKER_ID → INVALID (was migrated)
         *   NEW_SESSION_ID → VALID (user authenticated)
         */
    }
    
    /**
     * Code you might write to verify session ID changed
     */
    public void demonstrateSessionMigration(
            HttpServletRequest request1,
            HttpServletRequest request2) {
        
        String sessionId1 = request1.getSession().getId();
        String sessionId2 = request2.getSession().getId();
        
        // After authentication, these should be DIFFERENT
        if (!sessionId1.equals(sessionId2)) {
            System.out.println("✓ Session fixation prevented");
            System.out.println("  Old session: " + sessionId1);
            System.out.println("  New session: " + sessionId2);
        } else {
            System.out.println("✗ Session fixation VULNERABLE - session ID didn't change");
        }
    }
}

// ═════════════════════════════════════════════════════════════════════
// Session Configuration in application.properties:
// ═════════════════════════════════════════════════════════════════════

// server.servlet.session.cookie.same-site=none
// server.servlet.session.cookie.secure=true
// server.servlet.session.cookie.http-only=true
// server.servlet.session.cookie.max-age=3600
// server.servlet.session.timeout=3600

// What each does:
// - same-site=none: Allow cross-site access (needed for IdP redirects)
// - secure=true: Only send over HTTPS
// - http-only=true: Not accessible to JavaScript (XSS protection)
// - max-age=3600: Cookie expires in 1 hour
// - timeout=3600: Server-side session expires in 1 hour
```

**Interview talking points**:
1. Explain session fixation attack scenario
2. Explain how migrateSession() prevents it
3. Explain the difference between migrateSession() and newSession()
4. Explain what happens to session attributes after migration
5. Explain why you invalidate session on logout

---

## Scenario 6: "Write Rate Limiting Code"

**Interviewer might ask**: "The current implementation doesn't actually block brute force attacks. How would you implement real rate limiting?"

```java
// ✅ PROPER RATE LIMITING IMPLEMENTATION
// ════════════════════════════════════════

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.data.redis.core.RedisTemplate;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.time.Duration;
import java.util.concurrent.TimeUnit;

/**
 * Rate limiting filter to prevent brute force attacks
 * 
 * Strategy: Token bucket algorithm
 * - Each IP address gets X attempts per time window
 * - After X failures, IP is blocked for Y minutes
 * - Tracked in Redis (distributed, survives restarts)
 */
@Component
public class RateLimitingFilter extends OncePerRequestFilter {
    
    @Autowired
    private RedisTemplate<String, String> redisTemplate;
    
    private static final int MAX_LOGIN_ATTEMPTS = 5;
    private static final long LOCKOUT_DURATION_SECONDS = 15 * 60;  // 15 minutes
    private static final String ATTEMPTS_KEY_PREFIX = "login_attempts:";
    private static final String LOCKOUT_KEY_PREFIX = "login_lockout:";
    
    /**
     * Filter method called for every request
     */
    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain filterChain) throws ServletException, IOException {
        
        // Only apply rate limiting to login endpoints
        if (isLoginEndpoint(request)) {
            
            // Get client IP
            String clientIp = getClientIp(request);
            
            // Check if IP is locked out
            if (isLockedOut(clientIp)) {
                response.setStatus(HttpStatus.TOO_MANY_REQUESTS.value());
                response.setContentType("application/json");
                response.getWriter().write(
                    "{\"error\": \"Too many login attempts. Please try again later.\"}"
                );
                return;
            }
            
            // Check attempt count
            Integer attemptCount = getAttemptCount(clientIp);
            if (attemptCount != null && attemptCount >= MAX_LOGIN_ATTEMPTS) {
                // Lock out this IP
                lockOutIp(clientIp);
                response.setStatus(HttpStatus.TOO_MANY_REQUESTS.value());
                response.getWriter().write(
                    "{\"error\": \"Account locked due to too many failed attempts.\"}"
                );
                return;
            }
        }
        
        try {
            // Continue to next filter
            filterChain.doFilter(request, response);
            
        } catch (Exception e) {
            // If authentication failed, increment attempt counter
            if (isLoginEndpoint(request)) {
                String clientIp = getClientIp(request);
                incrementAttemptCount(clientIp);
            }
            throw e;
        }
    }
    
    /**
     * Check if request is to a login endpoint
     */
    private boolean isLoginEndpoint(HttpServletRequest request) {
        String path = request.getRequestURI();
        return path.contains("/auth") || 
               path.contains("/login") || 
               path.contains("/saml2");
    }
    
    /**
     * Extract client IP from request
     * Handles X-Forwarded-For header for proxied requests
     */
    private String getClientIp(HttpServletRequest request) {
        String xForwardedFor = request.getHeader("X-Forwarded-For");
        if (xForwardedFor != null && !xForwardedFor.isEmpty()) {
            return xForwardedFor.split(",")[0].trim();  // Get first IP in chain
        }
        return request.getRemoteAddr();
    }
    
    /**
     * Check if IP is currently locked out
     */
    private boolean isLockedOut(String clientIp) {
        String lockoutKey = LOCKOUT_KEY_PREFIX + clientIp;
        String value = redisTemplate.opsForValue().get(lockoutKey);
        return value != null;
    }
    
    /**
     * Get current attempt count for IP
     */
    private Integer getAttemptCount(String clientIp) {
        String attemptsKey = ATTEMPTS_KEY_PREFIX + clientIp;
        String value = redisTemplate.opsForValue().get(attemptsKey);
        return value != null ? Integer.parseInt(value) : 0;
    }
    
    /**
     * Increment attempt counter
     */
    private void incrementAttemptCount(String clientIp) {
        String attemptsKey = ATTEMPTS_KEY_PREFIX + clientIp;
        
        Long attempts = redisTemplate.opsForValue().increment(attemptsKey);
        
        if (attempts == 1) {
            // First attempt, set expiration
            // Counter expires after 1 hour (resets if no attempts for 1 hour)
            redisTemplate.expire(attemptsKey, 1, TimeUnit.HOURS);
        }
    }
    
    /**
     * Lock out an IP address
     */
    private void lockOutIp(String clientIp) {
        String lockoutKey = LOCKOUT_KEY_PREFIX + clientIp;
        redisTemplate.opsForValue().set(
            lockoutKey,
            "locked",
            Duration.ofSeconds(LOCKOUT_DURATION_SECONDS)
        );
        
        // Clear attempts counter when locked out
        String attemptsKey = ATTEMPTS_KEY_PREFIX + clientIp;
        redisTemplate.delete(attemptsKey);
    }
}

// Configuration to enable the filter:
// ────────────────────────────────────

@Configuration
public class SecurityFilterConfiguration {
    
    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        http
            // Add rate limiting filter before authentication
            .addFilterBefore(rateLimitingFilter(), UsernamePasswordAuthenticationFilter.class)
            .saml2Login(saml2 -> saml2 ...)
            // ... rest of config
            
        return http.build();
    }
    
    @Bean
    public RateLimitingFilter rateLimitingFilter() {
        return new RateLimitingFilter();
    }
}

// ═════════════════════════════════════════════════════════════════════
// Benefits of this approach:
// ─────────────────────────
// ✓ Actually blocks brute force (not just logs)
// ✓ Distributed (works across multiple instances with Redis)
// ✓ Respects time windows (lockout expires after 15 min)
// ✓ IP-based tracking (prevents single IP from hammering)
// ✓ Doesn't require database (uses Redis)
// 
// Testing:
// ────────
// 1. Make 5 failed login attempts from same IP
// 2. 6th attempt returns 429 Too Many Requests
// 3. Wait 15 minutes, attempt again → succeeds
```

**Interview talking points**:
1. Explain why in-memory counters don't work for distributed systems
2. Explain token bucket algorithm
3. Explain why you use Redis instead of database
4. Explain how lockout duration works
5. Explain how to test rate limiting

---

## Summary: Code Topics You Must Be Comfortable Writing

| Topic | Complexity | Time | Key Points |
|-------|-----------|------|-----------|
| JWT Validation | ★★★ | 5 min | parseClaimsJws(), exception handling, signature verify |
| JWT Generation | ★★★ | 5 min | claims, expiration, iss claim matching Kong |
| SAML Certificate | ★★★★ | 7 min | XXE prevention, parsing, credential wrapping |
| CORS Config | ★★ | 3 min | Explicit origins, allowCredentials security |
| Session Fixation | ★★ | 4 min | migrateSession(), invalidate on logout |
| Rate Limiting | ★★★★ | 8 min | Redis, token bucket, lockout logic |

**Practice plan for interview**:
1. Write JWT validation code WITHOUT looking at notes
2. Write JWT generation code WITHOUT looking at notes
3. Explain SAML certificate extraction step-by-step
4. Explain what's wrong with current CORS and how to fix
5. Draw session fixation attack scenario
6. Explain distributed rate limiting approach

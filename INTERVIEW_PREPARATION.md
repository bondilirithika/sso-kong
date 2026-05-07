# SAML SSO Integration with Kong API Gateway - Interview Deep Dive

## Executive Summary

I implemented a **centralized SAML-based Single Sign-On (SSO) system** using Kong API Gateway as the authentication proxy layer. This architecture enables multiple client applications to authenticate users once through Google SAML, then access protected resources across different services without re-authentication. The system issues JWT tokens for downstream API access and handles session management across service boundaries.

---

## PART 1: ARCHITECTURE OVERVIEW

### System Topology

```
┌─────────────────┐         ┌──────────────────┐         ┌─────────────────┐
│  Frontend       │         │   Kong API       │         │ SAML Auth       │
│  Applications   │────────▶│   Gateway        │◀────────│ Service (Java)  │
│                 │         │  Port 8000       │         │ Port 8080       │
└─────────────────┘         └──────────────────┘         └─────────────────┘
  - saml-auth-client                 ▲                          ▲
  - second-client-app                │                          │
  - Port 3000                         │                    Creates JWT
  - Port 3001                    Routes Traffic           (JJWT Library)
                              Validates JWT                  ▼
                              Manages Cookies          ┌─────────────────┐
                                                       │  Google SAML    │
                                                       │  Identity       │
                                                       │  Provider       │
                                                       └─────────────────┘
```

### Three Core Layers

1. **Frontend Layer** (React)
   - `saml-auth-client` and `second-client-app` (React SPAs)
   - No authentication logic in frontend
   - Kong handles auth redirects

2. **API Gateway Layer** (Kong)
   - All requests route through Kong
   - Validates JWT tokens from cookies
   - Enforces authentication policies
   - Handles CORS and session cookies

3. **Authentication Service Layer** (Java Spring Boot)
   - SAML2 Service Provider configuration
   - Communicates with Google SAML IdP
   - Generates JWT tokens
   - Logs authentication audit trail

---

## PART 2: COMPLETE SAML/JWT AUTHENTICATION FLOW

### Step-by-Step User Journey

#### **Step 1: User Accesses Frontend (Unauthenticated)**
```
User: http://localhost:3000
  ↓
Kong receives request to '/' (root-route)
  ↓
root-route has NO JWT plugin (explicitly allowed)
  ↓
Frontend serves React app (Home component)
```

**Code Reference**: [kong.yml](kong.yml#L75-L87) - root-route has no auth plugins

#### **Step 2: User Clicks "Login" Button**
```
Frontend detects auth needed
  ↓
Kong redirects to: http://localhost:8000/auth
  ↓
AuthController receives GET /auth
  ↓
Spring Security detects missing SAML auth
  ↓
Browser sent to: https://accounts.google.com/o/saml2/idp?idpid=C04jeke9h
```

**Code Reference**: 
- [SamlSecurityConfig.java](saml-auth-service/src/main/java/com/zenvinnovations/saml_auth_service/config/SamlSecurityConfig.java#L70) - `.loginPage("/auth")`
- [application.properties](saml-auth-service/src/main/resources/application.properties#L8) - SAML IdP URL

#### **Step 3: Google SAML Authentication**
```
User enters Google credentials
  ↓
Google validates credentials
  ↓
Google creates SAML Response XML:
  <samlp:Response>
    <Assertion>
      <Subject>user@example.com</Subject>
      <Conditions>
        <AudienceRestriction>
          <Audience>https://overseas-juice-helping-dividend.trycloudflare.com/saml2/service-provider-metadata/google</Audience>
        </AudienceRestriction>
      </Conditions>
      <AttributeStatement>
        <Attribute Name="email" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:basic">
          <AttributeValue>user@example.com</AttributeValue>
        </Attribute>
      </AttributeStatement>
    </Assertion>
  </samlp:Response>
  ↓
Google POST to: http://localhost:8000/login/saml2/sso/google (ACS URL)
```

**IMPORTANT SECURITY NOTE**: The ACS (Assertion Consumer Service) URL is:
- Registered with Google as trusted callback
- Must match configuration: `saml.acs-url` in application.properties
- Only this URL is trusted to receive SAML responses

**Code Reference**: [application.properties](saml-auth-service/src/main/resources/application.properties#L7)

#### **Step 4: Kong Routes SAML Response**
```
Google SAML POST: http://localhost:8000/login/saml2/sso/google
  ↓
Kong receives request (auth-route matches /login/saml2/sso/google)
  ↓
Kong forwards to: https://overseas-juice-helping-dividend.trycloudflare.com/login/saml2/sso/google
  ↓
Java SAML processor receives SAML Response
```

**Code Reference**: [kong.yml](kong.yml#L52-L62) - auth-route paths include /login

#### **Step 5: Spring Security SAML Processing**
```
SAML Response received
  ↓
SamlSecurityConfig validates:
  - SAML Assertion signature (using GoogleIDPMetadata.xml certificate)
  - Audience matches entity ID
  - Assertion not expired
  - InResponseTo attribute validation
  ↓
OpenSaml4AuthenticationProvider authenticates
  ↓
CustomSamlAuthenticationSuccessHandler invoked
```

**Code Reference**: [SamlSecurityConfig.java](saml-auth-service/src/main/java/com/zenvinnovations/saml_auth_service/config/SamlSecurityConfig.java#L95-L115)

**Certificate Validation Detail**:
```java
// Extracts Google's X509 certificate from GoogleIDPMetadata.xml
Saml2X509Credential verificationCredential = getGoogleCertificateFromMetadata();

// Uses OpenSAML to validate SAML signature
// This prevents man-in-the-middle attacks
verificationX509Credentials(c -> c.add(verificationCredential))
```

#### **Step 6: JWT Token Generation**
```
CustomSamlAuthenticationSuccessHandler executes
  ↓
JwtService.generateJwtToken(authentication) called
  ↓
Creates JWT:
{
  Header: {
    "alg": "HS256",
    "typ": "JWT"
  },
  Payload: {
    "sub": "user@example.com",
    "iss": "shared-key",
    "email": "user@example.com",
    "name": "user@example.com",
    "iat": 1704067200,
    "exp": 1704153600
  },
  Signature: HMAC-SHA256(secret)
}
  ↓
Token: eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyQGV4YW1wbGUuY29tIiwiaXNzIjoic2hhcmVkLWtleSIsImVtYWlsIjoidXNlckBleGFtcGxlLmNvbSIsIm5hbWUiOiJ1c2VyQGV4YW1wbGUuY29tIiwiaWF0IjoxNzA0MDY3MjAwLCJleHAiOjE3MDQxNTM2MDB9.signature
```

**Code Reference**: [JwtService.java](saml-auth-service/src/main/java/com/zenvinnovations/saml_auth_service/service/JwtService.java#L20-L32)

**Critical Points**:
1. `iss` claim set to "shared-key" - **MUST match Kong's key_claim_name**
2. Secret key: `your_strong_secret_key_at_least_32_chars_long` - **MUST match Kong's secret**
3. Expiration: 86400000ms = 24 hours
4. Algorithm: HMAC-SHA256 (same as Kong expects)

#### **Step 7: Redirect with Token**
```
CustomSamlAuthenticationSuccessHandler redirects:
  http://localhost:8000/?token=eyJhbGc...
  ↓
Browser follows redirect
  ↓
Kong root-route token handler (pre-function plugin) executes
  ↓
Extracts token from URL: kong.request.get_query_arg("token")
  ↓
Sets HTTP-only cookie:
  Set-Cookie: access_token=eyJhbGc...; HttpOnly; Path=/; SameSite=Lax; Max-Age=86400
  ↓
Cleans URL by redirecting to: /
```

**Code Reference**: [kong.yml](kong.yml#L195-L233) - Token handler plugin

**Why HTTP-only Cookie?**
- Token NOT accessible to JavaScript (prevents XSS attacks)
- Automatically sent by browser with every request
- Kong automatically validates token in cookie

#### **Step 8: Protected Route Access**
```
User now accesses: http://localhost:3000/dashboard
  ↓
React app makes request to protected route
  ↓
Kong receives request to /dashboard path
  ↓
dashboard-route has tag "protected-route"
  ↓
JWT plugin checks cookie for "access_token"
  ↓
Validates token:
  - Signature check using HMAC-SHA256
  - Expiration check
  - iss claim matches "shared-key"
  ↓
Token valid: Request forwarded to frontend service
Token invalid/expired: Kong returns 403 Forbidden → Redirect to login
```

**Code Reference**: [kong.yml](kong.yml#L300-L308) - JWT plugin configuration

---

## PART 3: DETAILED SECURITY IMPLEMENTATION

### 3.1 SAML Security

#### X509 Certificate Validation
```java
// SamlSecurityConfig.java - getGoogleCertificateFromMetadata()
private Saml2X509Credential getGoogleCertificateFromMetadata() throws Exception {
    Resource metadataResource = new ClassPathResource("saml/GoogleIDPMetadata.xml");
    
    // Parse XML (with XXE prevention)
    DocumentBuilderFactory dbFactory = DocumentBuilderFactory.newInstance();
    dbFactory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
    dbFactory.setFeature("http://xml.org/sax/features/external-general-entities", false);
    dbFactory.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
    
    // Extract certificate
    Document doc = dbFactory.newDocumentBuilder().parse(metadataResource.getInputStream());
    NodeList certList = doc.getElementsByTagName("ds:X509Certificate");
    String certContent = certList.item(0).getTextContent();
    
    // Parse X509 certificate
    CertificateFactory factory = CertificateFactory.getInstance("X.509");
    X509Certificate certificate = (X509Certificate) factory.generateCertificate(...);
    
    // Return credential for SAML signature verification
    return Saml2X509Credential.verification(certificate);
}
```

**What This Does**:
1. Reads Google's public certificate from metadata XML
2. Validates that SAML assertions are digitally signed by Google
3. Prevents attacker from forging SAML assertions without Google's private key

**XXE (XML External Entity) Prevention**:
```
✓ Disallows DOCTYPE declarations
✓ Disables external general entities
✓ Disables external parameter entities
→ Prevents SAML bomb attacks and entity expansion attacks
```

#### SAML Assertion Validation
```java
// In SamlSecurityConfig - filterChain()
.saml2Login(saml2 -> saml2
    .loginPage("/auth") 
    .successHandler(customSamlAuthenticationSuccessHandler)
    .authenticationManager(samlAuthenticationProvider::authenticate)
)

// Spring automatically validates:
// 1. Signature using X509Certificate
// 2. Assertion not expired (Conditions/NotOnOrAfter)
// 3. Audience matches (EntityID)
// 4. Subject confirmation - InResponseTo matches request
```

**Code Reference**: [SamlSecurityConfig.java](saml-auth-service/src/main/java/com/zenvinnovations/saml_auth_service/config/SamlSecurityConfig.java#L65-L88)

### 3.2 JWT Token Security

#### Token Generation
```java
public String generateJwtToken(Authentication authentication) {
    String username = authentication.getName();
    
    return Jwts.builder()
        .setSubject(username)
        .setIssuedAt(new Date())
        .setExpiration(new Date(System.currentTimeMillis() + jwtExpiration))
        .claim("iss", "shared-key")  // Issuer claim
        .claim("email", username)
        .claim("name", username)
        .signWith(Keys.hmacShaKeyFor(jwtSecret.getBytes()))  // HMAC-SHA256
        .compact();
}
```

**Security Features**:
1. **Secret Key**: 32+ character random string (HMAC-SHA256 requires 256-bit = 32 bytes)
2. **Algorithm**: HS256 (HMAC-SHA256) - symmetric signing
3. **Expiration**: 24 hours (86400000ms)
4. **Subject**: User email (from SAML assertion)
5. **Signature**: HMAC prevents token tampering

#### Token Validation
```java
public Claims validateToken(String token) {
    try {
        Claims claims = Jwts.parserBuilder()
            .setSigningKey(Keys.hmacShaKeyFor(jwtSecret.getBytes(StandardCharsets.UTF_8)))
            .build()
            .parseClaimsJws(token)  // Validates signature and expiration
            .getBody();
        return claims;
    } catch (Exception e) {
        logger.error("JWT validation failed: {}", e.getMessage(), e);
        throw e;
    }
}
```

**Validation Checks**:
- Signature verification (HMAC-SHA256)
- Expiration timestamp
- Format validation (3 parts separated by dots)

### 3.3 Kong API Gateway Security

#### Cookie Configuration
```yaml
server.servlet.session.cookie.same-site=none
server.servlet.session.cookie.secure=true
server.servlet.session.cookie.http-only=true
server.servlet.session.cookie.max-age=3600
```

**Explanation**:
- `SameSite=None`: Allows cross-site requests (necessary for IdP redirects)
- `Secure`: Only sent over HTTPS (prevents interception on HTTP)
- `HttpOnly`: Not accessible to JavaScript (XSS protection)
- `Max-Age=3600`: Cookie expires in 1 hour

#### JWT Plugin Configuration (Kong)
```yaml
- name: jwt
  route: api-route
  config:
    cookie_names:
      - access_token
    key_claim_name: iss
    claims_to_verify:
      - exp
    secret_is_base64: false
```

**How Kong Validates**:
1. Looks for JWT in cookie named `access_token`
2. Verifies signature using secret
3. Checks `iss` claim equals "shared-key"
4. Verifies `exp` claim (not expired)
5. If invalid → returns 403 Forbidden

#### CORS Plugin Configuration
```yaml
- name: cors
  config:
    origins:
      - "http://localhost:3000"
      - "http://localhost:3001"
      - "http://localhost:8000"
      - "https://overseas-juice-helping-dividend.trycloudflare.com"
    credentials: true
```

**Why CORS Needed**:
- Frontend on localhost:3000
- Kong on localhost:8000
- Different ports = different origins
- With `credentials: true`, cookies are sent with cross-origin requests

### 3.4 Session Management

#### Session Fixation Prevention
```java
.sessionManagement(session -> session
    .sessionCreationPolicy(SessionCreationPolicy.ALWAYS)
    .sessionFixation().migrateSession()  // Creates new session after auth
)
```

**How It Works**:
1. User arrives with no session
2. SAML authentication succeeds
3. Old session ID invalidated
4. New session ID created
5. Attacker cannot pre-set session ID

#### Logout Flow
```java
.logout(logout -> logout
    .logoutRequestMatcher(new AntPathRequestMatcher("/logout"))
    .logoutSuccessUrl("/")
    .invalidateHttpSession(true)  // Destroy server session
    .clearAuthentication(true)    // Clear security context
)

// Custom logout endpoint
@RequestMapping(value = "/custom-logout", method = {RequestMethod.POST, RequestMethod.GET})
public RedirectView logout(HttpServletRequest request) {
    HttpSession session = request.getSession(false);
    if (session != null) {
        session.invalidate();  // Destroy session on server
    }
    
    // Redirect to Kong's cookie clearing endpoint
    return new RedirectView("http://localhost:8000/kong-clear-cookies?redirect_to=" + redirectTo);
}
```

**Kong Cookie Clearing** (kong-clear-cookies-route):
```lua
local cookie_clear_headers = {
    "access_token=; Path=/; HttpOnly; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT",
    "JSESSIONID=; Path=/; HttpOnly; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT"
}

return kong.response.exit(302, nil, {
    ["Location"] = redirect_to,
    ["Set-Cookie"] = cookie_clear_headers
})
```

**What Happens on Logout**:
1. User clicks logout
2. AuthController invalidates server session
3. Redirects to Kong's `/kong-clear-cookies`
4. Kong clears both `access_token` and `JSESSIONID` cookies
5. Sets `Max-Age=0` (expires immediately)
6. Redirects user to home page
7. User no longer authenticated (no valid token)

---

## PART 4: POTENTIAL SECURITY FLAWS AND FIXES

### 🔴 CRITICAL ISSUE #1: CORS Wildcard with Credentials

**Current Configuration**:
```java
// CorsConfig.java
config.addAllowedOriginPattern("*");  // WILDCARD!
config.setAllowCredentials(true);    // WITH CREDENTIALS!
```

**Why This Is a Problem**:
```
CORS specification: allowCredentials=true + origins="*" = INVALID
This allows ANYONE to make authenticated requests on behalf of the user.

Scenario:
1. User logs into your app
2. User visits attacker.com
3. attacker.com makes request to http://localhost:8000/api/userinfo
4. Browser sends access_token cookie (allowCredentials=true)
5. Attacker receives user's private data
```

**FIX**:
```java
// ✓ CORRECT CorsConfig.java
@Configuration
public class CorsConfig {
    @Bean
    public WebMvcConfigurer corsConfigurer() {
        return new WebMvcConfigurer() {
            @Override
            public void addCorsMappings(CorsRegistry registry) {
                registry.addMapping("/**")
                    .allowedOriginPatterns("http://localhost:3000", "http://localhost:3001", "http://localhost:8000")
                    // .allowedOriginPatterns("*")  // ❌ REMOVE THIS
                    .allowedMethods("GET", "POST", "PUT", "DELETE", "OPTIONS")
                    .allowedHeaders("Content-Type", "Authorization")
                    .exposedHeaders("Authorization")
                    .allowCredentials(false)  // ✓ Change to false with wildcard
                    .maxAge(3600);
            }
        };
    }
}
```

**Alternative (Stricter)**:
```java
.allowedOrigins("http://localhost:3000", "http://localhost:3001")
.allowCredentials(true)  // ✓ Safe now - specific origins
```

### 🔴 CRITICAL ISSUE #2: JWT Secret Key Length

**Current Code**:
```properties
jwt.secret=your_strong_secret_key_at_least_32_chars_long
```

**Problem**: If the secret is exactly 32 characters of human-readable text:
```
Entropy = log₂(95^32) ≈ 209 bits
But this is for 32 ASCII characters
HMAC-SHA256 needs 256 bits of entropy
Recommended: Use 43+ URL-safe base64 characters or 64 random hex characters
```

**FIX**:
```bash
# Generate secure random key
openssl rand -base64 32  # or
openssl rand -hex 32

# Example output:
# xK3q7zN9pL2mR5vW8jX6cY4bZ1aS0dF9gH8jK7mN6oP5qR4s
```

**Then set**:
```properties
jwt.secret=xK3q7zN9pL2mR5vW8jX6cY4bZ1aS0dF9gH8jK7mN6oP5qR4s
```

### 🔴 ISSUE #3: Token in URL Parameter

**Current Code**:
```
http://localhost:8000/?token=eyJhbGc...
```

**Problems**:
1. Token visible in browser history
2. Token visible in logs
3. Token may be leaked in referrer headers
4. Bookmarking URL saves the token

**Evidence in Code** - [CustomSamlAuthenticationSuccessHandler.java](saml-auth-service/src/main/java/com/zenvinnovations/saml_auth_service/handler/CustomSamlAuthenticationSuccessHandler.java#L39):
```java
response.sendRedirect("http://localhost:8000/?token=" + token);
```

**FIX - Use POST Form**:
```java
// ✓ Better approach
@Override
public void onAuthenticationSuccess(HttpServletRequest request, HttpServletResponse response, 
                                  Authentication authentication) throws IOException {
    String token = jwtService.generateJwtToken(authentication);
    
    // Instead of URL redirect, use POST with form
    response.setContentType("text/html");
    response.getWriter().write(
        "<form method='POST' action='http://localhost:8000/set-token'>" +
        "<input type='hidden' name='token' value='" + token + "'>" +
        "<script>document.forms[0].submit();</script>" +
        "</form>"
    );
}
```

Then Kong's `/set-token` handler:
```lua
local token = kong.request.get_post_arg("token")
kong.response.set_header("Set-Cookie",
    "access_token=" + token + "; HttpOnly; Path=/; SameSite=Lax"
)
return kong.response.exit(302, nil, { ["Location"] = "/" })
```

### 🟡 ISSUE #4: Missing Rate Limiting

**Current Implementation**:
```java
// AuditService.java - Rate limiting in-memory only
private final Map<String, Integer> attemptCounter = new ConcurrentHashMap<>();

public void logAuthenticationAttempt(String clientId, String ipAddress) {
    String key = clientId + ":" + ipAddress;
    attemptCounter.merge(key, 1, Integer::sum);
    
    if (attemptCounter.getOrDefault(key, 0) > 10) {
        logger.warn("Suspicious activity detected");  // Only logs, doesn't block
    }
}
```

**Problems**:
1. In-memory counter lost on application restart
2. Logging doesn't actually prevent brute force
3. No actual rate limiting enforcement
4. No distributed rate limiting across multiple instances

**FIX - Using Spring Security Rate Limiting**:
```java
// ✓ Add to SamlSecurityConfig.java
@Bean
public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
    http
        .authorizeHttpRequests(authorize -> authorize...)
        .saml2Login(saml2 -> saml2
            .loginPage("/auth") 
            .failureHandler(new CustomFailureHandler())  // Add this
            .successHandler(customSamlAuthenticationSuccessHandler)
        )
        .addFilterBefore(rateLimitingFilter(), UsernamePasswordAuthenticationFilter.class)
        // ... rest of config
}

@Bean
public RateLimitingFilter rateLimitingFilter() {
    return new RateLimitingFilter(redisTemplate);  // Use Redis for distributed state
}

// RateLimitingFilter implementation
public class RateLimitingFilter extends OncePerRequestFilter {
    private final RedisTemplate<String, Integer> redisTemplate;
    private static final int MAX_ATTEMPTS = 5;
    private static final long LOCKOUT_TIME = 15 * 60;  // 15 minutes
    
    @Override
    protected void doFilterInternal(HttpServletRequest request, 
                                   HttpServletResponse response, 
                                   FilterChain filterChain) throws ServletException, IOException {
        String clientIp = request.getRemoteAddr();
        String key = "login_attempts:" + clientIp;
        
        Integer attempts = redisTemplate.opsForValue().get(key);
        
        if (attempts != null && attempts >= MAX_ATTEMPTS) {
            response.sendError(HttpStatus.TOO_MANY_REQUESTS.value(), 
                "Too many login attempts. Please try again later.");
            return;
        }
        
        try {
            filterChain.doFilter(request, response);
        } catch (Exception e) {
            // Increment attempts on failure
            attempts = attempts == null ? 1 : attempts + 1;
            redisTemplate.opsForValue().set(key, attempts, Duration.ofSeconds(LOCKOUT_TIME));
            throw e;
        }
    }
}
```

### 🟡 ISSUE #5: Missing CSRF Protection for SAML

**Current Code**:
```java
.csrf(csrf -> csrf
    .ignoringRequestMatchers("/api/**", "/auth", "/token", "/logout")
)
```

**Problem**: CSRF tokens not validated on `/login/saml2/sso/google`

**FIX**:
```java
.csrf(csrf -> csrf
    .ignoringRequestMatchers("/api/**", "/token")  // Keep these CSRF-exempt
    // DON'T ignore /auth - let Spring handle CSRF there
    // SAML endpoint should be protected by InResponseTo attribute validation
)
```

### 🟡 ISSUE #6: Audit Logging Only - No Persistence

**Current Code**:
```java
// AuditService.java
auditService.logSuccessfulAuthentication("kong", authentication.getName());
// ↓
logger.info("Successful authentication - ClientID: {}, User: {}, Time: {}", 
            clientId, username, LocalDateTime.now());
```

**Problem**: Logs are only in application logs, not searchable for audit trails

**FIX**:
```java
@Service
public class AuditService {
    @Autowired
    private AuditLogRepository auditLogRepository;  // JPA repository
    
    public void logSuccessfulAuthentication(String clientId, String username) {
        AuditLog log = new AuditLog();
        log.setEventType("AUTH_SUCCESS");
        log.setClientId(clientId);
        log.setUsername(username);
        log.setTimestamp(LocalDateTime.now());
        log.setIpAddress(RequestContextHolder.getRequestAttributes().getRequest().getRemoteAddr());
        
        auditLogRepository.save(log);  // Persist to database
        logger.info("Successful authentication - ClientID: {}, User: {}", clientId, username);
    }
    
    public void logFailedAuthentication(String clientId, String reason) {
        AuditLog log = new AuditLog();
        log.setEventType("AUTH_FAILURE");
        log.setClientId(clientId);
        log.setReason(reason);
        log.setTimestamp(LocalDateTime.now());
        
        auditLogRepository.save(log);
        logger.warn("Failed authentication - ClientID: {}, Reason: {}", clientId, reason);
    }
}

// Create AuditLog entity
@Entity
@Table(name = "audit_logs")
public class AuditLog {
    @Id @GeneratedValue
    private Long id;
    
    private String eventType;
    private String clientId;
    private String username;
    private String ipAddress;
    private String reason;
    private LocalDateTime timestamp;
    
    // getters/setters
}
```

### 🟡 ISSUE #7: Token Expiration Not Enforced Client-Side

**Current Frontend Code**:
```javascript
// App.js - Token cleanup
if (params.has('token')) {
    const url = new URL(window.location);
    url.searchParams.delete('token');
    window.history.replaceState({}, '', url);
}
```

**Problem**: Frontend doesn't proactively refresh expired tokens

**FIX**:
```javascript
// ✓ Add token refresh mechanism
export const useTokenRefresh = () => {
    const [isExpiringSoon, setIsExpiringSoon] = useState(false);
    
    useEffect(() => {
        const checkTokenExpiry = async () => {
            try {
                const response = await fetch('http://localhost:8000/api/token/validate', {
                    credentials: 'include'
                });
                
                if (response.status === 401) {
                    // Token expired, redirect to login
                    window.location.href = 'http://localhost:8000/auth';
                }
            } catch (error) {
                console.error('Token check failed:', error);
            }
        };
        
        // Check every 5 minutes (or exp - 5min)
        const interval = setInterval(checkTokenExpiry, 5 * 60 * 1000);
        return () => clearInterval(interval);
    }, []);
    
    return isExpiringSoon;
};
```

---

## PART 5: HOW EVERYTHING WORKS TOGETHER

### Request Flow Diagram

```
1. UNAUTHENTICATED REQUEST
   ┌─────────────────────┐
   │  Browser            │
   │  GET /dashboard     │
   └──────────┬──────────┘
              │
              ▼
   ┌──────────────────────────┐
   │  Kong (Port 8000)        │
   │  - dashboard-route match │
   │  - Has "protected-route" │
   │  - JWT plugin enabled    │
   └──────────┬───────────────┘
              │
              │ No access_token cookie found
              │
              ▼
   ┌──────────────────────────┐
   │  Kong JWT Plugin         │
   │  Returns: 403 Forbidden  │
   │  Redirect: /auth         │
   └──────────┬───────────────┘
              │
              ▼
   ┌──────────────────────────┐
   │  Auth Service (/auth)    │
   │  Detects no SAML auth    │
   │  Redirects to Google IdP │
   └──────────┬───────────────┘
              │
              ▼
   ┌──────────────────────────┐
   │  Google SAML IdP         │
   │  Shows login form        │
   └──────────┬───────────────┘

2. AUTHENTICATED REQUEST (After SAML + JWT)
   ┌─────────────────────┐
   │  Browser            │
   │  GET /dashboard     │
   │  Cookie: access_token=eyJ... │
   └──────────┬──────────┘
              │
              ▼
   ┌──────────────────────────┐
   │  Kong (Port 8000)        │
   │  - dashboard-route match │
   │  - JWT plugin checks     │
   └──────────┬───────────────┘
              │
              │ Extracts access_token from cookie
              │ Validates: signature, expiry, iss="shared-key"
              │
              ▼
   ┌──────────────────────────┐
   │  JWT Plugin Result       │
   │  ✓ Token Valid           │
   │  Forward request         │
   └──────────┬───────────────┘
              │
              ▼
   ┌──────────────────────────┐
   │  Frontend Service        │
   │  (React on Port 3000)    │
   │  Returns: Dashboard HTML │
   └──────────┬───────────────┘
              │
              ▼
   ┌─────────────────────┐
   │  Browser            │
   │  Renders Dashboard  │
   └─────────────────────┘
```

### Data Flow Example

**User authenticates with Google → Gets JWT → Accesses /api/userinfo**

```
Timeline:
T0: User clicks Login
    → Kong /auth route
    → Spring forwards to Google IdP

T1: User enters Google credentials
    → Google validates
    → Google creates SAML Response
    → Google POST to http://localhost:8000/login/saml2/sso/google

T2: SAML Response arrives at Kong
    → Kong routes to Auth Service
    → Auth Service validates SAML signature using GoogleIDPMetadata.xml
    → Spring Security processes SAML assertion
    → CustomSamlAuthenticationSuccessHandler triggered

T3: JWT Generation
    JwtService.generateJwtToken() creates:
    {
      sub: "user@example.com",
      iss: "shared-key",
      email: "user@example.com",
      exp: 1704153600,
      ...
    }
    Signed with HMAC-SHA256(secret)

T4: Token set as cookie
    Response.sendRedirect("http://localhost:8000/?token=eyJ...")
    Kong pre-function plugin extracts token
    Sets: Set-Cookie: access_token=eyJ...; HttpOnly; Path=/; Secure

T5: User clicks logout
    → /custom-logout endpoint
    → Session invalidated on Auth Service
    → Redirects to Kong /kong-clear-cookies
    → Kong clears access_token cookie (Max-Age=0)

T6: User tries to access /dashboard
    → Cookie now empty/expired
    → Kong JWT plugin fails validation
    → Kong redirects to /auth
    → User must re-authenticate
```

---

## PART 6: ARCHITECTURE ADVANTAGES & DISADVANTAGES

### ✅ ADVANTAGES

1. **Centralized Authentication**
   - All apps use same SAML provider
   - Single login for multiple applications
   - No authentication logic in frontend

2. **Stateless Tokens**
   - JWT tokens don't require server session storage
   - Scalable across multiple instances
   - Can be validated without database lookup

3. **Defense in Depth**
   - SAML signature validation
   - JWT signature validation
   - Http-only cookies prevent XSS
   - CORS configuration prevents CSRF

4. **IdP Agnostic**
   - Can switch from Google to Okta/Azure AD
   - Only metadata XML needs change
   - Business logic unchanged

### ❌ DISADVANTAGES & IMPROVEMENTS

1. **Token Revocation**
   - Tokens valid until expiry (no immediate logout)
   - **Fix**: Implement token blacklist/Redis cache

2. **No Refresh Tokens**
   - Users must re-authenticate after 24 hours
   - **Fix**: Add refresh token mechanism

3. **CORS Too Permissive**
   - Wildcard origins with credentials
   - **Fix**: See Issue #1 above

4. **No Distributed Sessions**
   - If application deployed on multiple servers
   - Sessions not shared across instances
   - **Fix**: Use distributed session store (Redis)

5. **Audit Logs Lost**
   - Only in application logs
   - **Fix**: See Issue #6 above

---

## PART 7: KEY CODE SNIPPETS FOR INTERVIEW

### Snippet 1: SAML Validation Flow
```java
// How SAML assertions are validated
@Bean
public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
    http
        .saml2Login(saml2 -> saml2
            .loginPage("/auth")
            .defaultSuccessUrl("/token", true)
            .successHandler(customSamlAuthenticationSuccessHandler)  // Called after SAML auth succeeds
            .loginProcessingUrl("/login/saml2/sso/google")         // ACS URL
        );
    
    return http.build();
}

// Spring Security automatically:
// 1. Validates SAML signature using X509Certificate from GoogleIDPMetadata.xml
// 2. Checks assertion expiration (NotOnOrAfter)
// 3. Verifies Audience matches entityId
// 4. Confirms Subject confirmation method
```

**Interview Answer Template**:
> "When Google sends the SAML response, Spring Security's OpenSaml4AuthenticationProvider automatically validates the digital signature using Google's public certificate extracted from the metadata XML. This ensures that only Google (holder of the private key) could have created the SAML response. We also validate the assertion hasn't expired and the audience matches our entity ID. Only after all these checks pass does the successHandler execute to generate the JWT."

### Snippet 2: JWT Generation with Security Context
```java
public String generateJwtToken(Authentication authentication) {
    String username = authentication.getName();
    
    // ⚠️ Key insight: using Claims, not a custom object
    // This ensures standard JWT structure that Kong can validate
    
    return Jwts.builder()
        .setSubject(username)                      // User identifier
        .setIssuedAt(new Date())                   // Token issued time
        .setExpiration(new Date(System.currentTimeMillis() + jwtExpiration))
        .claim("iss", "shared-key")                // MUST match Kong's key
        .claim("email", username)                  // From SAML principal
        .claim("name", username)
        .signWith(Keys.hmacShaKeyFor(jwtSecret.getBytes()), SignatureAlgorithm.HS256)
        .compact();
}

// Why this is secure:
// 1. Subject comes from Authentication object (validated by Spring)
// 2. HMAC-SHA256 prevents tampering
// 3. Expiration prevents indefinite use
// 4. Claims match what Kong expects
```

**Interview Answer Template**:
> "After SAML authentication succeeds, we generate a JWT token using the JJWT library. The token includes the user's email as the subject, sets a 24-hour expiration, and is signed with HMAC-SHA256 using a shared secret. Crucially, we include an 'iss' (issuer) claim set to 'shared-key' which must match Kong's configuration. This allows Kong to validate the token's signature using the same secret without contacting our service."

### Snippet 3: Cookie Management in Kong
```lua
-- Kong pre-function plugin (root-route)
local token = kong.request.get_query_arg("token")
if token then
    -- Set HTTP-only cookie
    kong.response.set_header("Set-Cookie",
        "access_token=" .. token ..
        "; HttpOnly" ..      -- JavaScript cannot access
        "; Path=/" ..         -- Available for all paths
        "; SameSite=Lax" ..   -- CSRF protection
        "; Max-Age=86400"     -- Expires in 24 hours
    )
    
    -- Redirect to clean URL
    return kong.response.exit(302, nil, {
        ["Location"] = redirect_url
    })
end
```

**Interview Answer Template**:
> "After JWT generation, we redirect the user back to Kong with the token in the URL parameter. Kong's pre-function plugin extracts this token and sets it as an HTTP-only cookie. The HttpOnly flag is critical—it prevents any JavaScript on the page from accessing the token, which protects against XSS attacks. The cookie is then automatically sent by the browser with every subsequent request, where Kong's JWT plugin validates it."

### Snippet 4: JWT Validation in Kong
```yaml
plugins:
  - name: jwt
    route: api-route
    config:
      cookie_names:
        - access_token           # Look for token in this cookie
      key_claim_name: iss        # The JWT claim that identifies the key
      claims_to_verify:
        - exp                    # Verify expiration
      secret_is_base64: false
      algorithm: HS256           # Match Java signing algorithm
```

**Kong JWT Validation Process**:
```
1. Extract access_token cookie from request
2. Decode JWT (3 parts: header.payload.signature)
3. Verify HMAC-SHA256 signature using secret
4. Check iss claim equals "shared-key"
5. Verify exp claim is in future
6. If all valid: allow request
7. If any check fails: return 403 Forbidden
```

---

## PART 8: POTENTIAL INTERVIEW QUESTIONS & ANSWERS

### Q1: "Walk me through the entire flow from user login to accessing a protected resource."

**Answer Structure**:
1. User accesses React app on localhost:3000
2. User clicks login, Kong redirects to /auth
3. Spring Security detects no SAML auth, redirects to Google
4. User authenticates with Google
5. Google sends SAML response to ACS URL
6. Spring validates SAML signature and assertion
7. CustomSamlAuthenticationSuccessHandler generates JWT
8. Token is set as HTTP-only cookie via Kong
9. User accesses /dashboard
10. Kong's JWT plugin validates token from cookie
11. Token valid, request forwarded to React app

### Q2: "How do you prevent SAML injection attacks?"

**Answer**:
> "We prevent SAML injection in three ways:
> 1. **Signature Validation**: We extract Google's X509 certificate from their metadata and use it to verify the SAML assertion's digital signature. This ensures only Google with their private key could have created the assertion.
> 2. **Audience Validation**: We verify the assertion's Audience element matches our entityId, preventing the assertion from being used with other applications.
> 3. **InResponseTo Validation**: We verify the assertion references the authentication request we sent, preventing replay attacks."

### Q3: "How does the JWT token prevent tampering?"

**Answer**:
> "JWTs consist of three parts: header.payload.signature. The signature is computed as:
> HMAC-SHA256(header.payload, secret_key)
> 
> If an attacker modifies any claim in the payload, the signature becomes invalid. Kong validates the signature using the same secret key, so it immediately detects any tampering. The attacker cannot forge a valid signature without knowing the secret key."

### Q4: "What's the security implication of HttpOnly cookies vs storing tokens in localStorage?"

**Answer**:
> "HttpOnly cookies have a critical security advantage over localStorage:
> - HttpOnly: Token not accessible to JavaScript, prevents XSS attacks
> - localStorage: Token accessible to JavaScript, XSS attack can steal it
> 
> However, HttpOnly cookies are vulnerable to CSRF. We mitigate this with:
> - SameSite=Lax flag (prevents cross-site cookie inclusion)
> - CSRF tokens for state-changing operations
> 
> localStorage also risks being accessible to third-party libraries or malicious JavaScript."

### Q5: "How does Kong handle authentication redirects for multiple client applications?"

**Answer**:
> "Kong has a single entry point (localhost:8000) that routes to multiple client apps:
> - /api/* → Backend API (protected by JWT)
> - /profile, /dashboard → React app on localhost:3000 (protected)
> - /app2/*, /app2/dashboard → Second app on localhost:3001 (protected)
> 
> When an unauthenticated request hits a protected route, Kong redirects to /auth. The Auth Service handles SAML and returns the JWT. Kong then sets the cookie for all domains, so all client apps can access it. This achieves SSO across multiple apps without duplicating authentication logic."

### Q6: "What happens if the JWT secret key is compromised?"

**Answer**:
> "If the secret key is compromised, an attacker can forge valid JWT tokens. This is extremely serious because:
> 1. Attacker can create tokens for any user
> 2. Attacker can extend token expiration
> 3. Attacker can create tokens with false claims
> 
> Mitigation:
> 1. Rotate secret key immediately
> 2. Keep old secret for short validation period to avoid sudden logout
> 3. Implement token blacklist for tokens signed with old key
> 4. Store secret in secure location (environment variable, secrets manager)
> 5. Limit secret access to minimum people
> 6. Consider using asymmetric signing (RSA) instead of HMAC for better auditability"

### Q7: "Explain the CORS configuration and potential security issues."

**Answer**:
> "Our current CORS config has a critical issue:
> ```
> allowedOriginPatterns("*")
> allowCredentials(true)
> ```
> 
> This violates CORS spec! Wildcard origins + credentials allows CSRF attacks. The fix:
> 
> ```
> allowedOrigins("http://localhost:3000", "http://localhost:3001")
> allowCredentials(true)
> ```
> 
> With explicit origins, browsers only send credentials to trusted domains. With wildcard, any website can make authenticated requests on the user's behalf."

### Q8: "How would you implement single logout (SLO) across all client apps?"

**Answer**:
> "Current implementation only clears local cookies. For true SLO:
> 
> 1. User clicks logout on any client app
> 2. Calls /custom-logout endpoint
> 3. Server invalidates session
> 4. Server sends logout request to Google SAML endpoint
> 5. Google invalidates IdP session
> 6. All client apps' tokens become invalid
> 7. Optionally: notify other client apps to clear local state
> 
> Implementation:
> ```java
> public class SamlSecurityConfig {
>     @Bean
>     public Saml2LogoutRequestResolver logoutRequestResolver() {
>         return new OpenSamlLogoutRequestResolver();
>     }
>     
>     @Bean
>     public Saml2LogoutResponseHandler logoutResponseHandler() {
>         return new OpenSamlLogoutResponseHandler();
>     }
> }
> ```"

### Q9: "How do you handle token expiration and refresh?"

**Answer**:
> "Current implementation:
> - Token expires after 24 hours
> - User must re-authenticate
> 
> Better approach - Refresh Tokens:
> ```
> 1. Issue both access_token (short-lived, 1 hour) and refresh_token (long-lived, 7 days)
> 2. Frontend sends refresh_token to /refresh endpoint before expiry
> 3. Backend validates refresh_token and issues new access_token
> 4. User never needs to re-authenticate for 7 days
> 5. If refresh_token compromised, only 7-day window of exposure
> 
> Implementation:
> - Store refresh_token in secure HttpOnly cookie
> - Implement /refresh endpoint that validates and reissues
> - Implement token rotation (refresh returns new refresh_token)
> ```"

### Q10: "What is the difference between HS256 (HMAC) and RS256 (RSA) signing?"

**Answer**:
> "
> | Feature | HS256 (HMAC) | RS256 (RSA) |
> |---------|-------------|-----------|
> | Key Type | Symmetric (secret) | Asymmetric (public/private) |
> | Signing | Uses shared secret | Uses private key |
> | Verification | Uses same secret | Uses public key |
> | Scalability | All servers need secret (risk!) | Public key can be distributed |
> | Revocation | Difficult - secret known to many | Easy - revoke certificate |
> | Performance | Faster | Slower |
> 
> For SAML/OAuth systems: RS256 is better because:
> - Multiple services can verify JWT using public key
> - Only auth service has private key
> - Easier to rotate keys
> - Better for microservices architecture
> 
> Current implementation uses HS256 because:
> - Simpler setup
> - Kong and Auth Service are tightly coupled
> - Faster performance
> - Sufficient for small systems
> 
> For production: switch to RS256"

---

## PART 9: CODE-LEVEL DEEP DIVES

### Deep Dive 1: SAML Certificate Extraction and Validation

```java
// SamlSecurityConfig.java - How Google's certificate is used

private Saml2X509Credential getGoogleCertificateFromMetadata() throws Exception {
    // Step 1: Load metadata XML from classpath
    Resource metadataResource = new ClassPathResource("saml/GoogleIDPMetadata.xml");
    
    // Step 2: Create XML parser with security hardening
    DocumentBuilderFactory dbFactory = DocumentBuilderFactory.newInstance();
    
    // XXE (XML External Entity) Prevention
    dbFactory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
    dbFactory.setFeature("http://xml.org/sax/features/external-general-entities", false);
    dbFactory.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
    
    // Why XXE prevention matters:
    // Without this, attacker could include:
    // <!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
    // This would read server files and include them in the XML
    
    // Step 3: Parse metadata XML
    Document doc = dbFactory.newDocumentBuilder().parse(metadataResource.getInputStream());
    doc.getDocumentElement().normalize();
    
    // Step 4: Extract certificate element
    // Metadata structure: <EntityDescriptor><IDPSSODescriptor><KeyDescriptor><KeyInfo><X509Data><X509Certificate>
    NodeList certList = doc.getElementsByTagName("ds:X509Certificate");
    
    if (certList.getLength() > 0) {
        String certContent = certList.item(0).getTextContent();
        
        // Step 5: Format certificate with PEM headers
        String formattedCert = "-----BEGIN CERTIFICATE-----\n" + 
                              certContent + 
                              "\n-----END CERTIFICATE-----";
        
        // Step 6: Parse certificate to X509Certificate object
        CertificateFactory factory = CertificateFactory.getInstance("X.509");
        X509Certificate certificate = (X509Certificate) factory.generateCertificate(
            new ByteArrayInputStream(formattedCert.getBytes(StandardCharsets.UTF_8))
        );
        
        // Step 7: Wrap in Spring Security credential for use in SAML validation
        return Saml2X509Credential.verification(certificate);
        
        // Now this credential is used by OpenSamlAuthenticationProvider:
        // provider.authenticate(Saml2AuthenticationToken token)
        // → extracts signature from SAML assertion
        // → verifies it using certificate.verify(signature)
        // → if signature invalid, authentication fails
    } else {
        throw new Exception("Certificate not found in metadata");
    }
}

// Why this matters in interview:
// Q: "How do you prevent SAML response forgery?"
// A: "Every SAML response from Google includes a digital signature. We extract
//     Google's public X509 certificate from their metadata XML and use it to verify
//     the signature. Since we have Google's public key but not their private key,
//     we can verify they created the response but cannot forge one ourselves."
```

### Deep Dive 2: Token Validation Chain

```java
// JwtService.java - Complete token validation

public Claims validateToken(String token) {
    logger.info("Validating JWT token: {}", token);
    try {
        // Step 1: Get signing key
        var signingKey = Keys.hmacShaKeyFor(jwtSecret.getBytes(StandardCharsets.UTF_8));
        
        // Step 2: Build parser with key
        var parser = Jwts.parserBuilder()
            .setSigningKey(signingKey)
            .build();
        
        // Step 3: Parse and validate in one step
        // This performs:
        // - Header parsing (alg, typ)
        // - Payload parsing (claims)
        // - Signature verification (critical security step)
        // - Expiration validation (automatic for parseClaimsJws)
        Claims claims = parser
            .parseClaimsJws(token)  // Throws exception if signature invalid
            .getBody();
        
        logger.info("JWT validated successfully. Claims: {}", claims);
        return claims;
        
    } catch (io.jsonwebtoken.security.SignatureException e) {
        // Token tampered with - signature doesn't match
        logger.error("Invalid signature: {}", e.getMessage());
        throw e;
    } catch (io.jsonwebtoken.ExpiredJwtException e) {
        // Token expired
        logger.error("Token expired: {}", e.getMessage());
        throw e;
    } catch (io.jsonwebtoken.MalformedJwtException e) {
        // Token format invalid (not 3 parts separated by dots)
        logger.error("Malformed token: {}", e.getMessage());
        throw e;
    } catch (Exception e) {
        // Other validation errors
        logger.error("JWT validation failed: {}", e.getMessage(), e);
        throw e;
    }
}

// Interview explanation:
// "The JJWT library's parseClaimsJws() method does the heavy lifting:
//  1. Splits token into 3 parts (header.payload.signature)
//  2. Base64 decodes header and payload
//  3. Re-computes HMAC-SHA256(header.payload, secret)
//  4. Compares computed signature with provided signature
//  5. If signatures don't match, throws SignatureException
//  6. Checks exp claim is in future
//  
//  This ensures:
//  - Token hasn't been modified (signature verification)
//  - Token hasn't expired (expiration check)
//  - Token has correct format"
```

### Deep Dive 3: Session Fixation Protection

```java
// SamlSecurityConfig.java - Session management

@Bean
public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
    http
        .sessionManagement(session -> session
            .sessionCreationPolicy(SessionCreationPolicy.ALWAYS)  // Always create session after auth
            .sessionFixation().migrateSession()                    // Migrate session ID after auth
        )
        .saml2Login(saml2 -> saml2 ...)
        .logout(logout -> logout
            .logoutRequestMatcher(new AntPathRequestMatcher("/logout"))
            .invalidateHttpSession(true)      // Destroy session on logout
            .clearAuthentication(true)        // Clear security context
        );
    
    return http.build();
}

// SESSION FIXATION ATTACK SCENARIO:
// 1. Attacker gets session with user: sends them a link with ?jsessionid=ATTACKER_SESSION_ID
// 2. User clicks link (gets ATTACKER_SESSION_ID as session)
// 3. User logs in with ATTACKER_SESSION_ID
// 4. Attacker uses ATTACKER_SESSION_ID to access as authenticated user
// 5. CRITICAL BUG if session ID doesn't change!

// HOW sessionFixation().migrateSession() PREVENTS THIS:
// 1. User arrives with ?jsessionid=ATTACKER_SESSION_ID
// 2. SAML authentication succeeds
// 3. Spring creates NEW session ID (e.g., NEW_SESSION_ID)
// 4. Old session (ATTACKER_SESSION_ID) invalidated
// 5. Attacker's old session ID now useless
// 6. User authenticated with NEW_SESSION_ID
// 7. Attacker cannot use old session

// Interview explanation:
// "After SAML authentication succeeds, Spring Security automatically creates a
//  new session ID and invalidates the old one. This prevents session fixation
//  attacks where an attacker tries to pre-set the session ID before the user
//  authenticates."
```

### Deep Dive 4: Cookie Security in Kong

```lua
-- kong.yml - Token handler plugin (detailed explanation)

local function handle_token_in_url()
    local token = kong.request.get_query_arg("token")
    if token then
        kong.log.notice("Found token in URL, setting secure cookie")
        
        -- Why this exact cookie configuration?
        local cookie_value = 
            "access_token=" .. token ..           -- Cookie name and value
            "; HttpOnly" ..                        -- JavaScript cannot access
            "; Path=/" ..                          -- Available for all paths
            "; SameSite=Lax" ..                    -- CSRF protection (Lax vs Strict)
            "; Max-Age=86400"                      -- Expires in 24 hours
        
        -- Why not Secure flag here?
        -- In development, traffic is HTTP (not HTTPS)
        -- In production, should add "; Secure" to only send over HTTPS
        
        -- Why SameSite=Lax (not Strict)?
        -- Lax: Allow cookie on top-level navigations (user clicks link from other site)
        -- Strict: Never send cookie on cross-site requests
        -- 
        -- We use Lax because:
        // - User might click login link from email or search result
        // - Link takes them to our site initially
        // - Cookie should be available for this legitimate use case
        
        kong.response.set_header("Set-Cookie", cookie_value)
        
        -- Clean the URL (remove token parameter)
        local redirect_url = "/"  -- or get from context
        return kong.response.exit(302, nil, {
            ["Location"] = redirect_url
        })
    end
end

-- Why remove token from URL after setting cookie?
-- 1. Token won't appear in browser history
// 2. Token won't be leaked in referrer headers
// 3. Token won't be visible if user bookmarks URL
// 4. Token won't be logged in server access logs

-- Interview explanation:
// "After authentication, the token comes in the URL for security reasons:
//  - It's only visible in the redirect request (not stored)
//  - It's only transmitted once (in the immediate redirect)
//  - It's immediately moved to a secure HTTP-only cookie
//  - The URL is then cleaned to remove the token
//  This protects against token leakage through browser history or logs."
```

---

## PART 10: PRODUCTION READINESS CHECKLIST

- [ ] **Secrets Management**
  - [ ] JWT secret stored in environment variable (not hardcoded)
  - [ ] JWT secret rotated regularly
  - [ ] Kong API key stored securely
  - [ ] SAML certificate pinning

- [ ] **HTTPS/TLS**
  - [ ] All URLs use HTTPS in production
  - [ ] Secure cookie flag enabled
  - [ ] Certificate validity checked

- [ ] **Rate Limiting**
  - [ ] Authentication attempts rate-limited
  - [ ] API endpoints rate-limited
  - [ ] Redis/distributed cache for rate limit state

- [ ] **Audit & Logging**
  - [ ] Authentication events logged to database
  - [ ] Failed login attempts tracked
  - [ ] Token generation logged
  - [ ] Logout events logged
  - [ ] Log retention policy defined

- [ ] **Token Management**
  - [ ] Refresh token implementation
  - [ ] Token revocation list
  - [ ] Token expiration monitoring
  - [ ] Key rotation procedure

- [ ] **Testing**
  - [ ] Unit tests for JWT generation/validation
  - [ ] Integration tests for SAML flow
  - [ ] Security tests for CORS
  - [ ] Load testing for Kong gateway

- [ ] **Monitoring**
  - [ ] Failed authentication alerts
  - [ ] Unusual activity detection
  - [ ] Token validation errors
  - [ ] Kong gateway health checks

---

## SUMMARY FOR INTERVIEW

**The 60-Second Pitch:**

"I implemented a centralized SAML Single Sign-On system with Kong API Gateway. Here's how it works:

1. **Entry Point**: Kong (localhost:8000) is the single gateway for all client applications
2. **Authentication**: Unauthenticated users are redirected to Google SAML IdP via our Java Spring Boot service
3. **SAML Validation**: We validate Google's SAML response signature using their X509 certificate from metadata
4. **JWT Generation**: After SAML authentication, we generate a JWT signed with HMAC-SHA256
5. **Cookie Security**: The JWT is set as an HTTP-only cookie (prevents XSS)
6. **API Protection**: Kong validates the JWT signature before forwarding requests to protected endpoints
7. **Session Management**: Sessions are migrated after authentication to prevent fixation attacks

The architecture provides centralized authentication across multiple React apps while maintaining strong security through certificate validation, JWT signing, and secure cookie handling. I've identified several improvements for production including implementing refresh tokens, persistent audit logging, and distributed rate limiting."

---

**Key Talking Points for Senior Engineer Interview:**

1. ✅ Full understanding of SAML flow and signature validation
2. ✅ JWT token generation, signing, and validation mechanisms
3. ✅ Security implications of cookie configuration and CORS
4. ✅ Session fixation prevention techniques
5. ✅ Identified 7 security issues with remediation strategies
6. ✅ Can explain at code-level how each component works
7. ✅ Understands cryptographic principles (HMAC, X509, digital signatures)
8. ✅ Knows how to improve the system for production

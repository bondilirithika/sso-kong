# SAML SSO System - Visual Flows & Code Walkthrough

## 1. Complete Authentication Flow Diagram

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                         SAML SSO AUTHENTICATION FLOW                         │
└─────────────────────────────────────────────────────────────────────────────┘

PHASE 1: UNAUTHENTICATED REQUEST
═════════════════════════════════════════════════════════════════════════════

Step 1.1: User Accesses Frontend
┌──────────────────────┐
│  User Browser        │
│  GET http://         │
│  localhost:3000/     │
└──────────┬───────────┘
           │
           │ (No JWT in cookie)
           ▼
┌──────────────────────────────┐
│  Kong API Gateway            │
│  Port 8000                   │
│  root-route matches "/"      │
└──────────┬───────────────────┘
           │
           │ (No JWT plugin on root-route)
           │ (Request allowed)
           ▼
┌──────────────────────────────┐
│  Frontend Service            │
│  React App (localhost:3000)  │
│  Returns: Home Component     │
└──────────────────────────────┘

Step 1.2: User Clicks Login Button
┌──────────────────────┐
│  Browser JavaScript  │
│  window.location =   │
│  "http://localhost:  │
│  8000/auth"          │
└──────────┬───────────┘
           │
           ▼
┌──────────────────────────────┐
│  Kong API Gateway            │
│  POST /auth                  │
│  Matches: auth-route         │
└──────────┬───────────────────┘
           │
           │ (No JWT validation for /auth)
           │ Forward to Auth Service
           ▼
┌──────────────────────────────────────┐
│  Spring Boot SAML Auth Service       │
│  Port 8080                           │
│  AuthController.getAuth()            │
│  or Auto-redirect by Spring Security │
└──────────┬────────────────────────────┘
           │
           │ (No SAML auth detected)
           │ (Return 302 redirect)
           ▼
REDIRECT TO: https://accounts.google.com/o/saml2/idp?idpid=C04jeke9h
    + EntityID parameter
    + AssertionConsumerServiceURL
    + Other SAML metadata


PHASE 2: GOOGLE AUTHENTICATION
═════════════════════════════════════════════════════════════════════════════

Step 2.1: Google Shows Login Form
┌──────────────────────┐
│  Google Login Form   │
│  User enters email   │
│  and password        │
└──────────┬───────────┘
           │
           │ (Validate credentials)
           │ (Check 2FA if enabled)
           ▼
Step 2.2: Google Creates SAML Response
┌────────────────────────────────────────────────────────┐
│ Google generates SAML Response XML:                    │
│                                                        │
│ <samlp:Response ID="..." IssueInstant="..." ...>      │
│   <saml:Assertion ID="..." IssueInstant="..." ...>    │
│     <saml:Subject>                                    │
│       <saml:NameID>user@example.com</saml:NameID>     │
│     </saml:Subject>                                   │
│     <saml:Conditions NotOnOrAfter="..." ...>         │
│       <saml:AudienceRestriction>                     │
│         <saml:Audience>https://overseas-juice-      │
│         helping-dividend.trycloudflare.com/saml2/   │
│         service-provider-metadata/google</Audience>  │
│       </saml:AudienceRestriction>                   │
│     </saml:Conditions>                               │
│     <ds:Signature>                                    │
│       <ds:SignatureValue>aBc123xyz...</ds:Signature> │
│     </ds:Signature>                                   │
│   </saml:Assertion>                                  │
│ </samlp:Response>                                     │
│                                                        │
│ ✓ SIGNED by Google's private key                     │
│ ✓ Contains user email as NameID                       │
│ ✓ Includes expiration time                           │
│ ✓ Contains audience (our entityId)                    │
└────────────────┬────────────────────────────────────┘
                 │
                 │ (POST request back to our ACS)
                 ▼
        User Browser receives
        auto-submitted form


PHASE 3: SAML VALIDATION & JWT GENERATION
═════════════════════════════════════════════════════════════════════════════

Step 3.1: Kong Routes SAML Response
┌──────────────────────────────────────────────────┐
│  Browser POST (form-submitted)                   │
│  URL: http://localhost:8000/login/saml2/sso/google│
│  DATA: SAMLResponse=<base64 encoded XML>         │
│  RelayState=xxx                                   │
└──────────┬───────────────────────────────────────┘
           │
           │ (Matches: auth-route)
           │ (No JWT validation for /login/saml2)
           │ (Forward to Auth Service)
           ▼
┌──────────────────────────────────────────────────┐
│  Auth Service Receives SAML Response             │
│  Port: 8080                                      │
│  /login/saml2/sso/google                         │
└──────────┬────────────────────────────────────────┘
           │
           │ Spring Security SAML2Provider receives
           │ and initiates validation

Step 3.2: SAML Signature Validation (CRITICAL!)
┌──────────────────────────────────────────────────────────────┐
│  SamlSecurityConfig.getGoogleCertificateFromMetadata()       │
│  1. Load: saml/GoogleIDPMetadata.xml from classpath         │
│  2. Parse XML (with XXE prevention)                         │
│  3. Extract <ds:X509Certificate> element                    │
│  4. Format with PEM headers                                 │
│  5. Parse into X509Certificate object                       │
│  6. Return Saml2X509Credential.verification(cert)           │
│                                                              │
│  Result: Public key ready for signature verification        │
└──────────┬───────────────────────────────────────────────────┘
           │
           ▼
┌──────────────────────────────────────────────────────────────┐
│  OpenSaml4AuthenticationProvider.authenticate()              │
│  1. Extract <ds:SignatureValue> from SAML Response         │
│  2. Recalculate: HMAC-SHA1(SAML data) using Google's cert  │
│  3. Compare with SignatureValue                             │
│  4. Verify Assertion NotOnOrAfter timestamp                 │
│  5. Verify Audience matches entityId                        │
│  6. Verify InResponseTo (request/response correlation)      │
│                                                              │
│  ✓ All checks pass → Return Saml2Authentication object     │
│  ✗ Any check fails → Throw AuthenticationException         │
└──────────┬───────────────────────────────────────────────────┘
           │
           │ (Authentication object contains user details)
           │ (Email: user@example.com)
           ▼

Step 3.3: CustomSamlAuthenticationSuccessHandler Executes
┌─────────────────────────────────────────────────────────┐
│  CustomSamlAuthenticationSuccessHandler                  │
│  .onAuthenticationSuccess()                              │
│                                                          │
│  1. Receive Authentication object                       │
│  2. Call JwtService.generateJwtToken(authentication)    │
└──────────┬────────────────────────────────────────────┘
           │
           ▼

Step 3.4: JWT Token Generation
┌──────────────────────────────────────────────────────────────────┐
│  JwtService.generateJwtToken()                                   │
│  ════════════════════════════════════════════════════════════    │
│  Input: Authentication object                                    │
│                                                                  │
│  1. username = authentication.getName()                          │
│     → "user@example.com" (from SAML NameID)                     │
│                                                                  │
│  2. Create JWT claims:                                           │
│     ┌──────────────────────────────────────────────────┐        │
│     │ Header:                                          │        │
│     │ {                                                │        │
│     │   "alg": "HS256",                               │        │
│     │   "typ": "JWT"                                  │        │
│     │ }                                                │        │
│     │                                                  │        │
│     │ Payload:                                         │        │
│     │ {                                                │        │
│     │   "sub": "user@example.com",                    │        │
│     │   "iss": "shared-key",           ← CRITICAL     │        │
│     │   "email": "user@example.com",                  │        │
│     │   "name": "user@example.com",                   │        │
│     │   "iat": 1704067200,                            │        │
│     │   "exp": 1704153600              ← 24 hours     │        │
│     │ }                                                │        │
│     └──────────────────────────────────────────────────┘        │
│                                                                  │
│  3. Sign with HMAC-SHA256:                                      │
│     signature = HMAC-SHA256(                                    │
│       header.payload,                                           │
│       secret = "your_strong_secret_key_at_least_32..."          │
│     )                                                            │
│                                                                  │
│  4. Compact: header.payload.signature                           │
│     eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyQGV4YW1wbGUuY29tIiwi... │
│                                                                  │
│  Output: Complete JWT token                                     │
│          (still in memory, not yet sent to client)              │
└──────────┬───────────────────────────────────────────────────────┘
           │
           │ (Return from JwtService to SuccessHandler)
           ▼

Step 3.5: Token Returned with Redirect
┌──────────────────────────────────────────────────────────────┐
│  CustomSamlAuthenticationSuccessHandler                      │
│  (continued)                                                │
│                                                             │
│  1. Receive JWT from JwtService                             │
│  2. Log audit event:                                        │
│     auditService.logSuccessfulAuthentication("kong",        │
│                                   "user@example.com")       │
│  3. Send redirect response:                                 │
│     response.sendRedirect(                                  │
│       "http://localhost:8000/?token=" + token               │
│     )                                                       │
│                                                             │
│  Browser receives: 302 redirect to                          │
│  http://localhost:8000/?token=eyJhbGci...                   │
└──────────┬────────────────────────────────────────────────┘
           │
           │ (Browser follows redirect)
           ▼

PHASE 4: COOKIE SETTING IN KONG
═════════════════════════════════════════════════════════════════════════════

Step 4.1: Kong Receives Token in URL
┌────────────────────────────────────────────────────────┐
│  Kong API Gateway                                      │
│  GET http://localhost:8000/?token=eyJhbGci...          │
│  Matches: root-route                                   │
│  Plugins: pre-function (token-handler)                 │
└──────────┬─────────────────────────────────────────────┘
           │
           │ Execute token-handler pre-function

Step 4.2: Kong Token Handler Plugin (Lua)
┌─────────────────────────────────────────────────────────────┐
│  Kong Lua Plugin: token-handler                             │
│  ════════════════════════════════════════════════════════   │
│                                                              │
│  local token = kong.request.get_query_arg("token")          │
│  if token then                                              │
│    ✓ Token found in URL                                    │
│                                                              │
│    kong.response.set_header("Set-Cookie",                  │
│      "access_token=" .. token ..                           │
│      "; HttpOnly" ..        ← JS cannot access            │
│      "; Path=/" ..           ← All paths                   │
│      "; SameSite=Lax" ..     ← CSRF protection            │
│      "; Max-Age=86400"       ← 24 hours                    │
│    )                                                       │
│                                                              │
│    Redirect to clean URL:                                  │
│    return kong.response.exit(302, nil, {                  │
│      ["Location"] = "/"                                   │
│    })                                                       │
│  end                                                        │
│                                                              │
│  Result: Browser receives:                                 │
│  ┌─────────────────────────────────────────────┐          │
│  │ HTTP 302 Found                              │          │
│  │ Location: /                                 │          │
│  │ Set-Cookie: access_token=eyJhbGci...;      │          │
│  │             HttpOnly; Path=/; SameSite=Lax │          │
│  └─────────────────────────────────────────────┘          │
│                                                              │
│  Browser stores cookie (cannot access from JS)             │
│  Browser automatically follows redirect to "/"             │
└──────────┬───────────────────────────────────────────────┘
           │
           │ (Browser now has access_token cookie)
           │ (Cookie sent with every subsequent request)
           │ (URL is clean - token not exposed)
           ▼


PHASE 5: PROTECTED RESOURCE ACCESS
═════════════════════════════════════════════════════════════════════════════

Step 5.1: User Accesses Protected Route
┌──────────────────────────────────┐
│  User clicks: /dashboard         │
│  Browser sends:                  │
│  GET /dashboard HTTP/1.1         │
│  Host: localhost:8000            │
│  Cookie: access_token=eyJhbGci.. │
└──────────┬──────────────────────┘
           │
           │ (Browser automatically sends cookie)
           ▼
┌────────────────────────────────────────────┐
│  Kong Dashboard Route                      │
│  Matches: dashboard-route                  │
│  Service: frontend-service (localhost:3000)│
│  Plugins:                                  │
│  - JWT validation (enabled)                │
└──────────┬─────────────────────────────────┘
           │
           │ (JWT plugin checks cookie)

Step 5.2: Kong JWT Plugin Validation
┌──────────────────────────────────────────────────────────┐
│  Kong JWT Plugin                                         │
│  ═══════════════════════════════════════════════════     │
│                                                          │
│  1. Extract cookie: access_token = eyJhbGci...          │
│                                                          │
│  2. Validate JWT structure:                             │
│     Split by "." → [header, payload, signature]         │
│     Decode header: {"alg":"HS256"}                       │
│     Decode payload: {"sub":"user@example.com",...}      │
│                                                          │
│  3. Verify signature:                                    │
│     recalc = HMAC-SHA256(header.payload, secret)        │
│     if recalc == signature → ✓ Valid signature         │
│     if recalc != signature → ✗ Token tampered          │
│                                                          │
│  4. Verify claims:                                       │
│     ✓ "iss" claim == "shared-key"                       │
│     ✓ "exp" timestamp > now (not expired)               │
│                                                          │
│  5. Decision:                                            │
│     All checks pass → Continue to next plugin           │
│     Any check fails → Return 403 Forbidden              │
└──────────┬────────────────────────────────────────────┘
           │
           │ ✓ Token valid
           │ ✓ JWT plugin allows request
           │
           ▼
┌────────────────────────────────────────────┐
│  Forward Request to Frontend Service       │
│  localhost:3000/dashboard                  │
│  (JWT plugin removes token from request)   │
└──────────┬─────────────────────────────────┘
           │
           ▼
┌────────────────────────────────────────────┐
│  React App Renders Dashboard Component     │
│  Returns HTML + JS + CSS                   │
└────────────────────────────────────────────┘


PHASE 6: LOGOUT FLOW
═════════════════════════════════════════════════════════════════════════════

Step 6.1: User Clicks Logout
┌──────────────────────────────────┐
│  Browser                         │
│  GET /custom-logout              │
│  Cookie: access_token=eyJhbGci.. │
└──────────┬──────────────────────┘
           │
           │ (Request with auth token)
           ▼
┌────────────────────────────────────────────────────┐
│  Kong Auth Route                                   │
│  Matches: logout-route (/custom-logout)            │
│  Plugins: pre-function (explicitly allow)          │
│           [No JWT validation]                      │
└──────────┬─────────────────────────────────────────┘
           │
           │ (No JWT check - bypass security)
           │ (This ensures logout always works)
           ▼
┌────────────────────────────────────────────────────────┐
│  Auth Service: AuthController.logout()                 │
│  ═══════════════════════════════════════════════════   │
│                                                        │
│  1. Get session:                                       │
│     HttpSession session = request.getSession(false)    │
│                                                        │
│  2. Invalidate if exists:                              │
│     if (session != null) {                             │
│       session.invalidate()  ← Destroys session         │
│     }                                                  │
│                                                        │
│  3. Log audit:                                         │
│     auditService.logLogoutEvent()                      │
│                                                        │
│  4. Redirect to Kong's cookie clearer:                 │
│     return new RedirectView(                           │
│       "http://localhost:8000/kong-clear-cookies"      │
│     )                                                  │
└──────────┬────────────────────────────────────────────┘
           │
           │ 302 redirect
           ▼

Step 6.2: Kong Clears Cookies
┌──────────────────────────────────────────────────────────┐
│  Kong route: kong-clear-cookies-route                    │
│  Plugins: pre-function                                   │
│                                                          │
│  Set-Cookie headers:                                     │
│  ┌─────────────────────────────────────────────┐        │
│  │ access_token=; Path=/; HttpOnly;            │        │
│  │   Max-Age=0; Expires=Thu, 01 Jan 1970...    │        │
│  │                                              │        │
│  │ JSESSIONID=; Path=/; HttpOnly;              │        │
│  │   Max-Age=0; Expires=Thu, 01 Jan 1970...    │        │
│  └─────────────────────────────────────────────┘        │
│                                                          │
│  Browser action:                                         │
│  - Max-Age=0 tells browser to delete cookie             │
│  - Expires=past date tells browser to delete           │
│  - Cookie is now empty                                  │
│                                                          │
│  Redirect: Location: /  ← Redirect to home              │
└──────────┬────────────────────────────────────────────┘
           │
           │ (Cookies deleted)
           │ (User redirected home)
           ▼

Step 6.3: Next Protected Request
┌──────────────────────────────────────────────────────────┐
│  User tries to access /dashboard                         │
│  GET /dashboard                                          │
│  Cookie: <empty - was deleted>                           │
└──────────┬────────────────────────────────────────────────┘
           │
           │ (No access_token cookie)
           ▼
┌────────────────────────────────────────────────────────┐
│  Kong JWT Plugin                                       │
│  No token found in cookie                              │
│                                                        │
│  Result: 403 Forbidden                                 │
│  (User must login again)                               │
└────────────────────────────────────────────────────────┘
```

---

## 2. Request/Response Message Flow

### Scenario: Token Validation Failure (What Happens)

```
Browser Request:
═══════════════
GET /api/userinfo HTTP/1.1
Host: localhost:8000
Cookie: access_token=EXPIRED_OR_INVALID_TOKEN

Kong Processing:
════════════════
1. Recognize: /api/userinfo matches api-route
2. JWT plugin is enabled on api-route
3. Extract cookie: "EXPIRED_OR_INVALID_TOKEN"
4. Try to validate:
   - HMAC-SHA256(header.payload, secret) ≠ signature
   → Signature check fails
5. Response decision: 403 Forbidden

Kong Response:
══════════════
HTTP/1.1 403 Forbidden
Content-Type: application/json

{
  "message": "Invalid signature"
}

Browser receives 403:
═══════════════════
Application code detects 403
Redirects user: window.location = "http://localhost:8000/auth"
User must login again
```

### Scenario: Token Validation Success (What Happens)

```
Browser Request:
═══════════════
GET /dashboard HTTP/1.1
Host: localhost:8000
Cookie: access_token=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyQGV4YW1wbGUuY29tIiwi...

Kong Processing:
════════════════
1. Recognize: /dashboard matches dashboard-route
2. JWT plugin enabled
3. Extract: eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyQGV4YW1wbGUuY29tIiwi...
4. Validate:
   - Decode header: ✓ {"alg":"HS256"}
   - Decode payload: ✓ {"sub":"user@example.com","exp":1704153600,...}
   - Check expiration: ✓ 1704153600 > now
   - Check iss claim: ✓ "shared-key" == configured key
   - Verify signature: ✓ HMAC matches
5. All checks pass

Kong forwards request:
═════════════════════
GET /dashboard HTTP/1.1
Host: localhost:3000
[Original headers preserved, JWT info available to frontend if needed]

Frontend Response:
══════════════════
HTTP/1.1 200 OK
Content-Type: text/html

<!DOCTYPE html>
<html>
  <body>
    <div id="dashboard">
      <!-- Dashboard content -->
    </div>
  </body>
</html>

Browser receives:
════════════════
✓ Status 200
✓ Dashboard content renders
✓ User can interact with protected resource
```

---

## 3. Security Validation Sequence Diagram

```
                        Time ↓
                         │
    User  │   Kong   │  SAML Auth  │  Google  │  JwtService
          │          │  Service    │   IdP    │
          │          │             │          │
    1. Login ───────────────────────────────────────→
          │          │             │          │
    2.    │          │  Redirect   │          │
          │          │  to Google  │          │
          │          ├─────────────────→     │
          │          │             │          │
    3.    │          │             │      Google
          │          │             │      Login Form
          │          │             ←───────┤
          │          │             │          │
    4.    │          │             │      Verify Creds
          │          │             │      Create SAML
          │          │             │      Response
          │          │             │
    5.    │          │   SAML Response (signed)
          │          │         ←─────────────┤
          │          │             │          │
    6.    │          │   Validate Signature   │
          │          │   Using X509Cert       │
          │          │             │          │
    7.    │          │   Validate Audience    │
          │          │   Check NotOnOrAfter   │
          │          │             │          │
    8.    │          ├──────────────────────────────→
          │          │  Generate JWT          │
          │          │  (HS256 signed)        │
          │          │← ─────────────────────┤
          │          │             │          │
    9.    │     Set Cookie          │          │
          │    (HTTP-only)          │          │
          │← ─────────────          │          │
          │          │             │          │
   10. Clean URL Redirect
          │          │             │          │
   11.   Token in Cookie (automatic)
          │          │             │          │
   12. Access /dashboard
          │          │             │          │
   13. Kong validates JWT signature
          │          │             │          │
   14. ✓ Valid → Forward request
          │   ────────────────────→│          │
          │          │             │          │
   15. ←─────────────────────────── Response │
          │          │             │          │
```

---

## 4. JWT Token Anatomy

```
JWT Token Format:
═════════════════

ENCODED:
eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyQGV4YW1wbGUuY29tIiwi
aXNzIjoic2hhcmVkLWtleSIsImVtYWlsIjoidXNlckBleGFtcGxlLmNvb
SIsIm5hbWUiOiJ1c2VyQGV4YW1wbGUuY29tIiwiaWF0IjoxNzA0MDY3Mj
AwLCJleHAiOjE3MDQxNTM2MDB9.HMAC_SIGNATURE_HERE


DECODED STRUCTURE:
══════════════════

┌─ Header (Base64 decoded)
│  {
│    "alg": "HS256",        ← Algorithm: HMAC SHA-256
│    "typ": "JWT"           ← Type: JSON Web Token
│  }
│
├─ Payload (Base64 decoded)
│  {
│    "sub": "user@example.com",      ← Subject (who)
│    "iss": "shared-key",            ← Issuer (who issued)
│    "email": "user@example.com",    ← Extra claim
│    "name": "user@example.com",     ← Extra claim
│    "iat": 1704067200,              ← Issued at (Unix timestamp)
│    "exp": 1704153600               ← Expires (Unix timestamp)
│  }
│
└─ Signature (Cryptographic hash)
   HMAC-SHA256(
     header_base64 + "." + payload_base64,
     secret_key = "your_strong_secret_key_at_least_32_chars_long"
   ) = SIGNATURE


How JWT Protects Against Tampering:
────────────────────────────────────

Scenario 1: Attacker modifies payload
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Original:     eyJhbGci.eyJzdWIiOiJ1c2VyIiwi...}.SIGNATURE_A
Modified:     eyJhbGci.eyJzdWIiOiJhZG1pbiIs...}.SIGNATURE_A ← Same signature!
                        └─ Changed "sub" to "admin"

Kong Validation:
1. Extract: header.payload.signature
2. Recalculate: HMAC-SHA256(header.modified_payload, secret)
3. Compare: recalc ≠ SIGNATURE_A
4. Result: SIGNATURE VERIFICATION FAILED → 403 Forbidden

Why it fails: Attacker doesn't know the secret key, so can't recalculate signature


Scenario 2: Attacker tries to create valid token without secret
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Attacker's attempt: eyJhbGci.eyJzdWIiOiJhZG1pbiIs...}.RANDOM_SIGNATURE

Kong Validation:
1. Extract: header.payload.signature
2. Recalculate: HMAC-SHA256(header.payload, secret) = CORRECT_SIGNATURE
3. Compare: CORRECT_SIGNATURE ≠ RANDOM_SIGNATURE
4. Result: SIGNATURE VERIFICATION FAILED → 403 Forbidden

Why it fails: Attacker cannot compute correct signature without the secret


Key Security Property:
──────────────────────
↓
Even if attacker sees the token, they cannot:
  ✗ Modify claims (signature would be invalid)
  ✗ Create new tokens (don't know secret)
  ✗ Extend expiration (signature would be invalid)

Only someone with the secret can:
  ✓ Create valid tokens
  ✓ Modify and resign tokens
  ✓ Validate token signatures
```

---

## 5. Code Path Walkthrough

### Path 1: SAML Authentication Entry Point

```java
// 1. User navigates to http://localhost:8000/auth
// 2. Kong routes to Auth Service
// 3. Request enters SamlSecurityConfig.filterChain()

@Bean
public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
    http
        .authorizeHttpRequests(authorize -> authorize
            .requestMatchers("/saml/**", "/api/token/validate", 
                            "/api/userinfo", "/auth", "/error", 
                            "/custom-logout", "/token", "/login/error")
            .permitAll()  // ← /auth is ALLOWED without authentication
            .anyRequest()
            .authenticated()
        )
        .saml2Login(saml2 -> saml2
            .loginPage("/auth")  // ← Shows auth page (or redirects to IdP)
            .defaultSuccessUrl("/token", true)  // ← After SAML success
            .successHandler(customSamlAuthenticationSuccessHandler)  // ← CRITICAL
            .authenticationManager(samlAuthenticationProvider::authenticate)
            .loginProcessingUrl("/login/saml2/sso/google")  // ← ACS URL
        );
    
    // ... rest of config
}

// FLOW:
// /auth → No SAML auth detected
//   ↓
// Spring auto-redirects to configured IdP URL
//   ↓
// Google shows login form
//   ↓
// User authenticates
//   ↓
// Google POSTs SAML response to /login/saml2/sso/google
//   ↓
// Spring validates SAML response
//   ↓
// customSamlAuthenticationSuccessHandler.onAuthenticationSuccess()
//   ↓
// Generate JWT and redirect with token
```

### Path 2: JWT Generation Pipeline

```java
// Entry point: CustomSamlAuthenticationSuccessHandler.onAuthenticationSuccess()

public void onAuthenticationSuccess(
    HttpServletRequest request,
    HttpServletResponse response,
    Authentication authentication) throws IOException {
    
    // Step 1: Generate JWT
    String token = jwtService.generateJwtToken(authentication);
    //        ↓
    //        JwtService.generateJwtToken() executes:
    //        
    //        String username = authentication.getName();
    //        return Jwts.builder()
    //            .setSubject(username)
    //            .setIssuedAt(new Date())
    //            .setExpiration(new Date(System.currentTimeMillis() + 86400000))
    //            .claim("iss", "shared-key")        // MUST match Kong config
    //            .claim("email", username)
    //            .claim("name", username)
    //            .signWith(Keys.hmacShaKeyFor(jwtSecret.getBytes()), 
    //                      SignatureAlgorithm.HS256)
    //            .compact();
    //
    //        Returns: Signed JWT string
    
    // Step 2: Log authentication
    auditService.logSuccessfulAuthentication("kong", authentication.getName());
    
    // Step 3: Redirect with token in URL
    response.sendRedirect("http://localhost:8000/?token=" + token);
    //        ↓
    //        Browser receives 302 redirect
    //        Browser follows redirect to http://localhost:8000/?token=eyJ...
    //        Kong receives request with token in URL
    //        Kong pre-function plugin extracts token
    //        Kong sets HTTP-only cookie
    //        Cookie is now available for subsequent requests
}
```

### Path 3: Kong JWT Validation on Protected Route

```yaml
# Configuration in kong.yml
- name: jwt
  route: api-route
  config:
    cookie_names:
      - access_token            # Look for token in this cookie
    key_claim_name: iss         # Use 'iss' claim to find the key
    claims_to_verify:
      - exp                     # Verify expiration
    secret_is_base64: false
```

```
// Execution flow when request arrives:

Kong processes GET /api/userinfo:
│
├─ Step 1: Extract JWT from cookie
│  token = request.cookies["access_token"]
│  = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyQGV4YW1wbGUuY29tIiwi..."
│
├─ Step 2: Decode header (no verification yet)
│  header = base64_decode(part1)
│  = {"alg":"HS256","typ":"JWT"}
│
├─ Step 3: Decode payload (no verification yet)
│  payload = base64_decode(part2)
│  = {"sub":"user@example.com","iss":"shared-key","exp":1704153600,...}
│
├─ Step 4: Look up key using 'iss' claim
│  iss_value = payload["iss"] = "shared-key"
│  secret = kong_config.secrets["shared-key"]
│  = "your_strong_secret_key_at_least_32_chars_long"
│
├─ Step 5: Verify signature
│  recalculated = HMAC-SHA256(part1 + "." + part2, secret)
│  provided = part3
│  if recalculated ≠ provided
│    → Return 403 Forbidden
│    (Token may have been tampered)
│
├─ Step 6: Verify claims
│  if payload["exp"] < now
│    → Return 403 Forbidden
│    (Token expired)
│
│  if payload["iss"] ≠ "shared-key"
│    → Return 403 Forbidden
│    (Wrong issuer)
│
└─ Step 7: All checks passed
   → Continue to next plugin / forward request
   → Request goes to api-route's service
   → User receives response
```

---

## 6. Security Validation Checklist (What Interviewer Will Ask)

```
✓ IMPLEMENTED CORRECTLY:
────────────────────────

1. SAML Signature Validation
   ✓ Extract X509Certificate from metadata
   ✓ Verify SAML response signature
   ✓ XXE attack prevention
   ✓ Audience validation

2. JWT Signing
   ✓ HMAC-SHA256 algorithm
   ✓ Proper secret key length
   ✓ Standard claims (sub, iss, exp, iat)
   ✓ Token not accessible to JavaScript

3. Session Security
   ✓ Session fixation prevention (migrate session)
   ✓ Secure cookies (HttpOnly, Path, Max-Age)
   ✓ Session invalidation on logout
   ✓ CORS protection (should improve)

4. Error Handling
   ✓ JWT validation failures logged
   ✓ Signature mismatches detected
   ✓ Expired tokens rejected
   ✓ Proper HTTP status codes (403, 401)


❌ ISSUES TO DISCUSS (Proactively!):
───────────────────────────────────

1. CORS Configuration
   Problem: allowedOriginPatterns("*") + allowCredentials(true)
   Impact: CSRF attacks possible
   Fix: Use explicit origins

2. No Token Refresh
   Problem: Tokens valid for 24 hours, no refresh mechanism
   Impact: Users must re-authenticate after 24 hours
   Fix: Implement refresh token endpoint

3. Token in URL (Temporary)
   Problem: Visible in browser history, referrer headers, logs
   Impact: Token exposure risk
   Mitigation: Moved to HTTP-only cookie immediately
   Fix: Use POST form submission instead of URL param

4. Rate Limiting
   Problem: Audit service logs only, doesn't block
   Impact: Brute force attacks possible
   Fix: Implement distributed rate limiting with Redis

5. Audit Logging
   Problem: Logs in-memory/application logs only
   Impact: No persistent audit trail
   Fix: Store audit logs in database

6. No Certificate Pinning
   Problem: Metadata cached at startup
   Impact: Certificate rotation requires restart
   Fix: Implement certificate pinning or periodic refresh
```

---

## 7. Troubleshooting Guide (For Interview Questions)

### "Why is user getting 403 on protected routes?"

```
DIAGNOSTIC FLOW:

1. Check if JWT in cookie:
   → Open DevTools → Application → Cookies
   → Is "access_token" cookie present?
   
   NO: User hasn't authenticated
       → Ask user to visit /auth
       → Complete SAML flow
       → Return to application
   
   YES: Proceed to step 2

2. Check cookie value:
   → Copy access_token value
   → Paste into jwt.io (online decoder)
   → Check if it's valid JWT format
   
   INVALID FORMAT: Token corrupted
       → Clear cookies
       → Reauthenticate
   
   VALID FORMAT: Proceed to step 3

3. Check expiration:
   → In jwt.io, look at "exp" claim
   → Convert to readable date
   → Is exp > current time?
   
   EXPIRED: Token is too old
       → Clear cookies
       → Reauthenticate
       → Or implement refresh token
   
   NOT EXPIRED: Proceed to step 4

4. Check signature:
   → In jwt.io, paste secret: "your_strong_secret_key_at_least_32_chars_long"
   → Does it say "Signature Verified"?
   
   NOT VERIFIED: Secret mismatch or token tampered
       → Check if secret matches in:
          - application.properties (Auth Service)
          - kong.yml (Kong Gateway)
       → Must be EXACTLY the same
       → Restart services if changed
   
   VERIFIED: Proceed to step 5

5. Check iss claim:
   → In jwt.io, look at "iss" claim
   → Is it "shared-key"?
   
   NOT "shared-key": Wrong issuer
       → Check JwtService.generateJwtToken()
       → Verify claim being set correctly
   
   "shared-key": All checks pass
       → Issue is elsewhere (Kong configuration)
       → Check Kong route configuration
       → Verify JWT plugin is enabled
       → Check Kong logs

ROOT CAUSE DECISION TREE:
──────────────────────────
No token → User not authenticated
Invalid format → Token corrupted  
Expired → Reauthenticate
Signature not verified → Secret mismatch
Wrong iss claim → JWT generation issue
All looks good → Kong configuration issue
```

### "Why is SAML authentication failing?"

```
DIAGNOSTIC FLOW:

1. Check if redirect to Google happens:
   → Browser DevTools → Network tab
   → Navigate to /auth
   → Do you see redirect to accounts.google.com?
   
   NO REDIRECT: Spring Security not configured properly
       → Check SamlSecurityConfig.saml2Login()
       → Check if Google IdP URL configured
       → Restart application
   
   GOOGLE SHOWS: Proceed to step 2

2. Enter Google credentials:
   → User attempts to login
   
   ERROR FROM GOOGLE: 
       → Check if ACS URL registered
       → Check if entity ID matches
       → Verify with Google Cloud console
       → Check Google IdP configuration
   
   SUCCESS (Returns to your site): Proceed to step 3

3. Check Spring logs:
   → Look for "OpenSaml4AuthenticationProvider"
   → Look for "SAML response"
   → Look for "Signature"
   
   "SIGNATURE VERIFICATION FAILED":
       → GoogleIDPMetadata.xml might be stale
       → Google changed their certificate
       → Download fresh metadata
       → Place in saml/GoogleIDPMetadata.xml
       → Restart application
   
   "AUDIENCE VALIDATION FAILED":
       → Configured entity ID doesn't match
       → Check application.properties
       → Check google SAML admin console
       → Must match exactly
   
   "ASSERTION EXPIRED":
       → Clock skew issue
       → Check server time is correct
       → In application.properties:
          spring.security.saml2.relyingparty.registration.google.validation.response-time-validation-skew=3600
       → Increased from default (should be < 60 seconds)
   
   SUCCESS ("SAML authentication successful"):
       → Authentication succeeded
       → CustomSamlAuthenticationSuccessHandler should execute
       → Check if JWT generated
       → Check if redirect happening
       → Proceed to step 4

4. Check JWT generation:
   → Logs should show "Generated JWT token"
   → Check if token is returned in redirect
   
   TOKEN MISSING:
       → Check CustomSamlAuthenticationSuccessHandler
       → Verify it's being called
       → Check if JwtService.generateJwtToken() working
   
   TOKEN PRESENT: Proceed to step 5

5. Check redirect:
   → Browser should receive redirect with token in URL
   → Should see: Location: http://localhost:8000/?token=eyJ...
   
   NO REDIRECT:
       → Check SuccessHandler return value
       → Verify response.sendRedirect() is called
   
   REDIRECT RECEIVED: Proceed to step 6

6. Check Kong cookie setting:
   → Browser should receive Set-Cookie header
   → Should see: Set-Cookie: access_token=eyJ...; HttpOnly; ...
   
   NO COOKIE:
       → Check Kong pre-function plugin
       → Check plugin is enabled on root-route
       → Check Kong logs for errors
   
   COOKIE SET: JWT flow succeeded!
       → User can now access protected routes
```

This comprehensive guide should help you walk through the entire system confidently and diagnose any issues during the interview!

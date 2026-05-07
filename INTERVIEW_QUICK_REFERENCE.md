# SAML SSO with Kong - Quick Reference Guide for Interview

## 🎯 30-Second Elevator Pitch

"I implemented a centralized SAML SSO system where Kong API Gateway acts as the single authentication proxy. After Google validates credentials via SAML, we generate a JWT token and set it as an HTTP-only cookie. Kong validates the JWT on every request, preventing unauthenticated access. This enables seamless login across multiple client applications."

---

## 📊 System Components

| Component | Purpose | Port | Technology |
|-----------|---------|------|------------|
| **Kong Gateway** | Routes requests, validates JWT tokens | 8000 | Lua plugins |
| **SAML Auth Service** | Handles SAML/OAuth flow, generates JWT | 8080 | Spring Boot 3.2 + Spring Security |
| **Frontend Apps** | React SPAs (no auth logic) | 3000, 3001 | React + Axios |
| **Google IdP** | SAML Identity Provider | Remote | Google Accounts |

---

## 🔄 Critical Flow (Must Know This Cold)

```
User → Kong /auth 
  ↓ (redirect)
Spring Security SAML2Provider
  ↓ (redirect)
Google IdP (user enters credentials)
  ↓ (POST SAML Response)
Spring validates signature using X509Cert
  ↓ (CustomSamlAuthenticationSuccessHandler)
JwtService generates JWT with HS256
  ↓ (redirect with token in URL)
Kong pre-function plugin sets HTTP-only cookie
  ↓ (clean URL, redirect home)
User authenticated (access_token in cookie)
  ↓ (user navigates to /dashboard)
Kong JWT plugin validates token signature
  ↓ (if valid)
Request forwarded to React app
```

---

## 🔒 Security Layers (Must Explain All 4)

### Layer 1: SAML Signature Validation
```
Google SAML Response XML → Extract <ds:X509Certificate>
  ↓
Load from saml/GoogleIDPMetadata.xml
  ↓
Parse X509 certificate (prevent XXE attacks)
  ↓
OpenSaml4AuthenticationProvider validates digital signature
  ↓
If signature invalid → Authentication fails (401)
```

**Why This Matters**: Prevents attacker from forging SAML responses

### Layer 2: JWT Signature Validation  
```
JWT: header.payload.signature
  ↓
Kong extracts from access_token cookie
  ↓
Recalculates: HMAC-SHA256(header.payload, secret)
  ↓
Compares with provided signature
  ↓
If tampered → Kong rejects (403)
```

**Why This Matters**: Prevents token modification without detection

### Layer 3: HTTP-Only Cookies
```
Set-Cookie: access_token=JWT; HttpOnly; Path=/; SameSite=Lax
  ↓
Browser stores cookie
  ↓
JavaScript cannot access (document.cookie cannot read it)
  ↓
Browser automatically sends with every request
```

**Why This Matters**: XSS attack cannot steal token

### Layer 4: SameSite Attribute
```
Attacker site sends request to kong.com
  ↓
Browser checks: Is attacker.com same as cookie's origin (localhost:8000)?
  ↓
SameSite=Lax → Allow for top-level navigation only
  ↓
If cross-site POST → Cookie NOT sent
```

**Why This Matters**: CSRF protection

---

## 🚨 Critical Interview Questions & Answers

### Q: "How do you prevent SAML injection attacks?"
**A:** "Three mechanisms:
1. **Certificate Validation**: We extract Google's public X509 certificate from their metadata and verify every SAML response signature. Only Google with their private key could create a valid signature.
2. **Audience Validation**: The SAML assertion includes an Audience element that must match our entityId. This prevents the assertion from being reused with other applications.
3. **InResponseTo Validation**: The assertion references the authentication request we sent, preventing replay attacks."

### Q: "Why use HTTP-only cookies instead of localStorage?"
**A:** "HTTP-only cookies are immune to XSS attacks because JavaScript cannot access them. If we stored the JWT in localStorage, any XSS vulnerability would leak the token. However, HTTP-only cookies are vulnerable to CSRF, which we mitigate with SameSite=Lax."

### Q: "What's in a JWT token and how do you prevent tampering?"
**A:** "JWTs have three parts:
- Header: {\"alg\": \"HS256\"}
- Payload: {\"sub\": \"user@example.com\", \"exp\": 1704153600, \"iss\": \"shared-key\"}
- Signature: HMAC-SHA256(header.payload, secret)

If an attacker modifies the payload, they must recalculate the signature. Since they don't know the secret key, they can't create a valid signature. Kong validates the signature immediately, so any tampering is detected."

### Q: "How does Kong know what secret to use for JWT validation?"
**A:** "The JWT includes an 'iss' (issuer) claim set to 'shared-key'. Kong's JWT plugin configuration specifies:
- key_claim_name: iss
- secret: 'your_strong_secret_key_at_least_32_chars_long'

Kong reads the 'iss' claim, looks it up against configured secrets, and validates the signature. This allows Kong to support multiple issuers if needed."

### Q: "What happens on logout?"
**A:** "
1. User calls /custom-logout endpoint
2. Server invalidates session: session.invalidate()
3. Server redirects to Kong's /kong-clear-cookies
4. Kong sets both cookies to expired (Max-Age=0):
   - access_token=; Max-Age=0; Expires=Thu, 01 Jan 1970...
   - JSESSIONID=; Max-Age=0; Expires=Thu, 01 Jan 1970...
5. Browser deletes cookies
6. User redirected home
7. Next request to protected route: no token → Kong redirects to login"

### Q: "Identify a critical security flaw in your implementation"
**A:** "The CORS configuration uses wildcard origins with credentials:
```
allowedOriginPatterns('*')
allowCredentials(true)
```
This is invalid per CORS spec and allows CSRF attacks. Any website can make authenticated requests on the user's behalf. The fix is explicit origins:
```
allowedOrigins('http://localhost:3000', 'http://localhost:3001')
allowCredentials(true)
```"

### Q: "How would you implement token refresh?"
**A:** "Add refresh tokens with longer expiration:
1. On login, issue both:
   - access_token (1 hour, in HTTP-only cookie)
   - refresh_token (7 days, in HTTP-only cookie)
2. Before access_token expires, client calls /refresh endpoint
3. Server validates refresh_token and issues new access_token
4. Implement token rotation: new refresh_token in response
5. If refresh_token compromised, exposure limited to 7 days"

---

## 💻 Key Code Patterns

### Pattern 1: SAML Certificate Extraction
```java
// Always happens in production setup
DocumentBuilderFactory dbFactory = DocumentBuilderFactory.newInstance();
dbFactory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
dbFactory.setFeature("http://xml.org/sax/features/external-general-entities", false);

Document doc = dbFactory.newDocumentBuilder().parse(metadata);
NodeList certList = doc.getElementsByTagName("ds:X509Certificate");
String certContent = certList.item(0).getTextContent();

CertificateFactory factory = CertificateFactory.getInstance("X.509");
X509Certificate certificate = (X509Certificate) factory.generateCertificate(...);

return Saml2X509Credential.verification(certificate);
```

**Interview talking point**: "Notice the XXE (XML External Entity) prevention. Without these feature disables, an attacker could include `<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>` to read server files."

### Pattern 2: JWT Generation
```java
return Jwts.builder()
    .setSubject(username)
    .setIssuedAt(new Date())
    .setExpiration(new Date(System.currentTimeMillis() + 86400000))  // 24 hours
    .claim("iss", "shared-key")        // MUST match Kong's key
    .claim("email", username)
    .signWith(Keys.hmacShaKeyFor(jwtSecret.getBytes()), SignatureAlgorithm.HS256)
    .compact();
```

**Interview talking point**: "The 'iss' claim is critical - it must exactly match what Kong expects. If it doesn't, Kong will reject the token."

### Pattern 3: Kong JWT Validation
```yaml
plugins:
  - name: jwt
    config:
      cookie_names:
        - access_token
      key_claim_name: iss
      claims_to_verify:
        - exp
```

**Interview talking point**: "Kong automatically validates three things: signature using HMAC-SHA256, the 'iss' claim matches configured key, and 'exp' claim hasn't passed."

### Pattern 4: Session Fixation Prevention
```java
.sessionManagement(session -> session
    .sessionFixation().migrateSession()  // Creates new session ID after auth
)
```

**Interview talking point**: "After successful SAML authentication, Spring Security creates a new session ID and invalidates the old one. This prevents session fixation attacks."

---

## 🔐 Security Checklist for Interview

- ✅ SAML signature validated using X509Certificate
- ✅ JWT signature prevents tampering (HMAC-SHA256)
- ✅ Token in HTTP-only cookie prevents XSS
- ✅ SameSite=Lax prevents CSRF
- ✅ Session migration prevents session fixation
- ❌ CORS configuration too permissive (know how to fix this!)
- ❌ No token refresh mechanism (mention this as improvement)
- ❌ No audit log persistence (know how to implement)
- ❌ Token in URL temporarily (explain why this is acceptable)

---

## 📈 Before/After Diagram

### BEFORE (Without SSO)
```
Client A (localhost:3000)    Client B (localhost:3001)
  ↓ login                      ↓ login
  Auth Service A (8080)        Auth Service B (8081)
  [User authenticates twice]   [Duplicate auth code]
```

### AFTER (With SSO)
```
Client A (localhost:3000)    Client B (localhost:3001)
  ↓ login                      ↓ login
  Kong API Gateway (8000)
  ↓
  SAML Auth Service (8080)
  ↓
  Google IdP
  ↓ SAML Response
  [ONE authentication, issued JWT for all clients]
```

---

## 🎓 Topics to Study More

1. **SAML vs OAuth 2.0 vs OpenID Connect**
   - When to use which
   - SAML mainly for B2B (enterprise), OAuth/OIDC for B2C

2. **JWT vs Session Tokens**
   - JWT: stateless, verified locally
   - Sessions: stateful, requires server lookup

3. **Cryptography Fundamentals**
   - HMAC-SHA256: symmetric signing
   - RSA: asymmetric signing
   - X509 certificates: public key infrastructure

4. **CORS vs CSRF vs XSS**
   - CORS: Cross-Origin Resource Sharing (allows cross-origin requests)
   - CSRF: Cross-Site Request Forgery (attacker makes request in your name)
   - XSS: Cross-Site Scripting (attacker injects JavaScript)

5. **Microservices Authentication**
   - How to authenticate between services
   - Service-to-service tokens vs user tokens
   - API key management

---

## 🚀 Final Interview Tips

1. **Start with the happy path**: Explain the entire flow from login to protected resource access
2. **Then zoom in on security**: Explain each security layer and why it matters
3. **Address the flaws proactively**: Show you've thought critically about security
4. **Have code examples ready**: Be able to explain specific lines and their purpose
5. **Connect to production concerns**: Mention rate limiting, audit logs, key rotation
6. **Show depth, not breadth**: Better to deeply understand one topic than superficially know many

---

## 📝 Practice Questions to Ask Yourself

1. Explain SAML signature validation without looking at notes
2. Draw the authentication flow diagram
3. Explain what happens on logout step-by-step
4. Identify 3 security issues and fixes
5. Explain why HTTP-only cookies are better than localStorage
6. Draw the cookie validation flow in Kong
7. Explain session fixation attack and prevention
8. Explain JWT token structure and how tampering is detected
9. Compare HS256 vs RS256 signing
10. Explain CORS and why wildcard + credentials is dangerous

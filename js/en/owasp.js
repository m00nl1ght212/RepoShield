// English text for the OWASP lists in js/owasp.js (same keys). The official names stay as they are.
export const CATS_EN = {
  A01: {
    name: 'Broken access control',
    plain: 'Someone can see or do things they should not: read other users’ data, get into admin areas or touch files on the server.',
    define: 'Broken access control occurs when the application does not check whether a user is allowed to do what they request, which makes it possible to read other users’ data, get into admin areas or reach files on the server.',
    tips: [
      'Deny access by default and grant only what is needed.',
      'Check on the server (never only in the browser) that the user is allowed to perform each action.',
      'Do not build file paths or URLs from data sent by the user.',
    ],
  },
  A02: {
    name: 'Security misconfiguration',
    plain: 'The application works, but with dangerous settings: debug mode on, permissions that are too open or sensitive files published.',
    define: 'Security misconfiguration occurs when the application is deployed with dangerous settings: debug mode on, permissions that are too open or sensitive files published.',
    tips: [
      'Use separate configurations for development and production.',
      'Turn off debugging and detailed error messages in production.',
      'Do not commit .env files, database dumps or keys to the repository.',
    ],
  },
  A03: {
    name: 'Software supply chain failures',
    plain: 'The project uses third-party libraries. If one of them has a known flaw, the application inherits it.',
    define: 'Software supply chain failures occur when the project brings in third-party libraries or tools with known flaws, which the application inherits without having written them.',
    tips: [
      'Update the dependencies regularly.',
      'Use a lockfile (package-lock.json, poetry.lock…) to pin versions.',
      'Turn on automatic alerts such as Dependabot or Renovate.',
    ],
  },
  A04: {
    name: 'Cryptographic failures',
    plain: 'Sensitive data is not properly protected: it is encrypted with obsolete algorithms (MD5, SHA-1, DES), travels over unencrypted HTTP, or the keys are written in the code. Anyone who intercepts the traffic or gets a copy of the data can read it.',
    define: 'Cryptographic failures occur when sensitive data is encrypted with obsolete algorithms (MD5, SHA-1, DES), travels over unencrypted HTTP or depends on keys written in the code. Anyone who intercepts the traffic or obtains a copy of the data can read it.',
    tips: [
      'Use HTTPS for all communications.',
      'Use modern algorithms (AES-GCM, SHA-256, bcrypt/argon2 for passwords).',
      'Keep keys out of the code, in environment variables or a secrets manager.',
    ],
  },
  A05: {
    name: 'Injection',
    plain: 'The application mixes user data with instructions (an SQL query, a system command, HTML or JavaScript) without keeping them apart, and an attacker can send data that runs as part of those instructions: SQL injection, command injection or XSS.',
    define: 'Injection occurs when the application combines user data with instructions (an SQL query, a system command, HTML or JavaScript) without keeping them apart, so that the data runs as part of the instructions. It includes SQL injection, command injection and XSS.',
    tips: [
      'Never mix user data directly into SQL queries, commands or HTML.',
      'Use parameterized queries and functions that escape data automatically.',
      'Validate input against allow-lists of permitted values.',
    ],
  },
  A06: {
    name: 'Insecure design',
    plain: 'The problem is not in one line of code but in how the application was conceived: basic protections that should have been there from the start are missing.',
    define: 'Insecure design occurs when protections that should have been part of the application from its conception are missing, such as attempt limits or controls against the abuse of a feature. The flaw lies not in a specific line of code but in the approach.',
    tips: [
      'Analyze how each feature could be abused before building it.',
      'Limit the number of attempts on logins and forms.',
      'Document how to report security problems (SECURITY.md).',
    ],
  },
  A07: {
    name: 'Authentication failures',
    plain: 'It is possible to pass yourself off as someone else: passwords written in the code, poorly protected sessions or tokens that are not verified.',
    define: 'Authentication failures occur when it is possible to impersonate someone else: passwords written in the code, poorly protected sessions or tokens that are not verified.',
    tips: [
      'Never write passwords, tokens or API keys in the code.',
      'Always verify token signatures (JWT) and use long, random secrets.',
      'Limit login attempts and offer two-factor authentication (2FA).',
    ],
  },
  A08: {
    name: 'Software or data integrity failures',
    plain: 'The application trusts code or data without checking it has not been tampered with: CDN scripts without a verified hash, deserialization of outside data or CI workflows that run other people’s code.',
    define: 'Software or data integrity failures occur when the application trusts code or data without checking that it has not been tampered with: CDN scripts without a verified hash, deserialization of outside data or CI workflows that run third-party code.',
    tips: [
      'Add the integrity attribute (SRI) to scripts loaded from a CDN.',
      'Do not deserialize user data with unsafe formats (pickle, unserialize…).',
      'Pin CI/CD actions to specific versions and review their permissions.',
    ],
  },
  A09: {
    name: 'Security logging and alerting failures',
    plain: 'What happens is not logged, or is logged badly: an attack can go unnoticed, or the logs store private data (passwords, cards).',
    define: 'Security logging and alerting failures occur when the application does not log what happens, or logs it badly, so that an attack goes unnoticed or the logs store private data (passwords, cards).',
    tips: [
      'Log logins, access failures and important errors.',
      'Never write passwords, tokens or personal data to the logs.',
      'Set up alerts for suspicious activity.',
    ],
  },
  A10: {
    name: 'Mishandling of exceptional conditions',
    plain: 'When something fails, the application reacts badly: it ignores the error, stays in an insecure state or shows internal details to the user.',
    define: 'Mishandling of exceptional conditions occurs when the application reacts badly to a failure: it ignores the error, stays in an insecure state or shows internal details to the user.',
    tips: [
      'Do not swallow errors silently: log them and respond safely.',
      'Show generic messages to the user; keep the details in the logs.',
      'On failure, deny access instead of allowing it (“fail closed”).',
    ],
  },

  API1: {
    name: 'Broken object level authorization',
    plain: 'The API returns or changes a record (an order, an invoice, a profile) just because someone asks for its number, without checking that it belongs to them.',
    define: 'Broken object level authorization occurs when the API returns or changes a record (an order, an invoice, a profile) based on its identifier, without checking that it belongs to whoever requests it.',
    tips: [
      'In every endpoint that receives an id, check that the object belongs to the user making the request.',
      'Filter queries by the authenticated user (WHERE owner_id = current_user).',
      'Use hard-to-guess identifiers (UUIDs), but never as the only protection.',
    ],
  },
  API2: {
    name: 'Broken authentication',
    plain: 'It is possible to pass yourself off as another user or as the application itself: unverified tokens, API keys in plain sight or unprotected logins.',
    define: 'Broken authentication occurs when it is possible to impersonate another user or the application itself: unverified tokens, API keys in plain sight or unprotected logins.',
    tips: [
      'Verify the signature and expiry of every token (JWT) on the server.',
      'Never put API keys or passwords in the code or in the URL.',
      'Limit login and password-reset attempts.',
    ],
  },
  API3: {
    name: 'Broken object property level authorization',
    plain: 'The API returns more fields than needed (password hashes, internal data) or lets users change fields they should not touch, such as “isAdmin” or “balance” (mass assignment).',
    define: 'Broken object property level authorization occurs when the API returns more fields than needed (password hashes, internal data) or allows changes to reserved fields such as “isAdmin” or “balance” (mass assignment).',
    tips: [
      'Do not save the request body directly: copy only the allowed fields.',
      'Define which fields each response returns instead of sending the whole object.',
      'Use validation schemas (DTOs, serializers) with explicit field lists.',
    ],
  },
  API4: {
    name: 'Unrestricted resource consumption',
    plain: 'Nothing stops someone from making thousands of requests, asking for millions of records in one request or uploading huge files, which overloads the service or drives up the bill.',
    define: 'Unrestricted resource consumption occurs when nothing prevents thousands of requests, millions of records in a single request or huge file uploads, which overloads the service or drives up costs.',
    tips: [
      'Limit requests per user and IP (rate limiting).',
      'Set a maximum page size, request body size and file size.',
      'In GraphQL, limit query depth and cost.',
    ],
  },
  API5: {
    name: 'Broken function level authorization',
    plain: 'A regular user can call functions meant for administrators (delete users, see all orders) because the endpoint does not check their role.',
    define: 'Broken function level authorization occurs when an unprivileged user can call functions reserved for administrators (deleting users, listing all orders) because the endpoint does not check their role.',
    tips: [
      'Deny by default and require a specific role on every admin route.',
      'Group admin routes behind a shared authorization middleware.',
      'Test every endpoint with an unprivileged user.',
    ],
  },
  API6: {
    name: 'Unrestricted access to sensitive business flows',
    plain: 'Legitimate features (buying, booking, commenting, inviting) can be automated at scale to hoard stock, spam or abuse promotions.',
    define: 'Unrestricted access to sensitive business flows occurs when legitimate features (buying, booking, commenting, inviting) can be automated at scale to hoard stock, send spam or abuse promotions.',
    tips: [
      'Identify which flows would hurt the business if automated.',
      'Add per-account limits, verification (CAPTCHA) or bot detection to those flows.',
      'Watch for unusual patterns: many purchases in a row, mass sign-ups…',
    ],
  },
  API7: {
    name: 'Server-side request forgery (SSRF)',
    plain: 'The API downloads a URL the user gives it. An attacker can use it to reach internal services that should not be reachable from outside.',
    define: 'Server-side request forgery (SSRF) occurs when the API downloads a URL supplied by the user, which allows an attacker to reach internal services that should not be reachable from outside.',
    tips: [
      'Do not fetch URLs sent by the user; if it is necessary, use an allow-list of domains.',
      'Block internal addresses (127.0.0.1, 10.x, 169.254.169.254…).',
      'Turn off automatic redirects for those requests.',
    ],
  },
  API8: {
    name: 'Security misconfiguration',
    plain: 'The API works, but with dangerous settings: open CORS, detailed errors, no HTTPS, outdated libraries or debugging turned on.',
    define: 'Security misconfiguration occurs when the API is deployed with dangerous settings: open CORS, detailed errors, no HTTPS, outdated libraries or debugging turned on.',
    tips: [
      'Use separate configurations for development and production.',
      'Restrict CORS to the origins that actually use the API.',
      'Return generic errors and keep dependencies up to date.',
    ],
  },
  API9: {
    name: 'Improper inventory management',
    plain: 'Old, test or undocumented versions of the API are still published, with fewer protections than the current one.',
    define: 'Improper inventory management occurs when old, test or undocumented versions of the API are still published, with fewer protections than the current one.',
    tips: [
      'Keep a list of every published API, version and environment.',
      'Document the API (OpenAPI) and retire old versions.',
      'Do not expose test environments with real data.',
    ],
  },
  API10: {
    name: 'Unsafe consumption of third-party APIs',
    plain: 'The API blindly trusts the responses of other services: it accepts them unencrypted, without verifying the certificate or without validating their content.',
    define: 'Unsafe consumption of third-party APIs occurs when the API trusts the responses of other services without question: it accepts them unencrypted, without verifying the certificate or without validating their content.',
    tips: [
      'Always use HTTPS and verify certificates when calling other services.',
      'Validate and limit the data received from third parties just like user data.',
      'Do not follow redirects blindly, and set timeouts.',
    ],
  },

  M1: {
    name: 'Improper credential usage',
    plain: 'The app carries passwords, API keys or tokens inside it. Anyone can download the app, unpack it and read them.',
    define: 'Improper credential usage occurs when the app ships with passwords, API keys or tokens inside it. Anyone can download the app, unpack it and read them.',
    tips: [
      'Do not ship secret keys in the app: whatever is installed on the phone is public.',
      'Ask the server for short-lived, per-user tokens instead of using fixed keys.',
      'Store the user’s credentials in the Keystore (Android) or the Keychain (iOS).',
    ],
  },
  M2: {
    name: 'Inadequate supply chain security',
    plain: 'The app includes libraries or SDKs with known flaws, or its build and release process can be tampered with.',
    define: 'Inadequate supply chain security occurs when the app includes libraries or SDKs with known flaws, or when its build and release process can be tampered with.',
    tips: [
      'Keep third-party libraries and SDKs up to date.',
      'Pin versions and review the permissions of the CI/CD workflows.',
      'Keep the app’s signing keys out of the repository.',
    ],
  },
  M3: {
    name: 'Insecure authentication and authorization',
    plain: 'The app decides on the phone itself who the user is or what they can do, or the server does not check it properly. An attacker can bypass that logic.',
    define: 'Insecure authentication and authorization occur when the app decides on the device itself who the user is or what they can do, or when the server does not check it properly, so that an attacker can bypass that logic.',
    tips: [
      'Do all identity and permission checks on the server.',
      'Verify tokens (JWT) on the server and use sessions that expire.',
      'Limit login attempts and offer two-factor authentication.',
    ],
  },
  M4: {
    name: 'Insufficient input and output validation',
    plain: 'The app uses outside data (forms, deep links, WebViews, server responses) without validating it, which allows injection or running code.',
    define: 'Insufficient input and output validation occurs when the app uses outside data (forms, deep links, WebViews, server responses) without validating it, which allows injection or code execution.',
    tips: [
      'Validate all outside data, including deep links and Intents.',
      'Use parameterized queries in SQLite.',
      'In WebViews, turn off JavaScript and file access if they are not needed.',
    ],
  },
  M5: {
    name: 'Insecure communication',
    plain: 'The app sends data unencrypted or accepts any certificate. On a public Wi-Fi network someone can read or change what is sent.',
    define: 'Insecure communication occurs when the app sends data unencrypted or accepts any certificate. On a public Wi-Fi network, a third party can read or change what is transmitted.',
    tips: [
      'Always use HTTPS and do not allow cleartext traffic (cleartext / ATS).',
      'Never accept every certificate or turn off server name checks.',
      'Consider certificate pinning in sensitive apps.',
    ],
  },
  M6: {
    name: 'Inadequate privacy controls',
    plain: 'The app exposes personal data: it writes it to the logs, shares it with third parties needlessly or asks for more permissions than it uses.',
    define: 'Inadequate privacy controls occur when the app exposes personal data: it writes it to the logs, shares it with third parties needlessly or requests more permissions than it uses.',
    tips: [
      'Do not write personal data or tokens to the logs (Logcat, console).',
      'Ask only for the permissions that are really needed and explain why.',
      'Collect as little data as possible and comply with privacy laws such as the GDPR.',
    ],
  },
  M7: {
    name: 'Insufficient binary protections',
    plain: 'It is easy to decompile the app, read its logic or modify it (for example, to remove payments or ads) and redistribute it.',
    define: 'Insufficient binary protections occur when the app is easy to decompile, read or modify (for example, to remove payments or ads) and redistribute.',
    tips: [
      'Turn on code obfuscation and shrinking (R8/ProGuard) in release builds.',
      'Do not keep critical logic or secrets only in the app.',
      'Consider tamper or root/jailbreak detection in sensitive apps.',
    ],
  },
  M8: {
    name: 'Security misconfiguration',
    plain: 'The app is released with dangerous settings: debug mode, unencrypted backups, components open to other apps or cloud services left open.',
    define: 'Security misconfiguration occurs when the app is released with dangerous settings: debug mode, unencrypted backups, components open to other apps or cloud services left open.',
    tips: [
      'Turn off debugging in the released version.',
      'Mark components that other apps should not use as not exported.',
      'Review the rules of Firebase and other cloud services.',
    ],
  },
  M9: {
    name: 'Insecure data storage',
    plain: 'The app stores tokens, passwords or personal data where other apps or someone holding the phone can read them: unencrypted preferences, files or databases.',
    define: 'Insecure data storage occurs when the app stores tokens, passwords or personal data where other apps or whoever holds the device can read them: unencrypted preferences, files or databases.',
    tips: [
      'Store secrets in the Keystore/EncryptedSharedPreferences (Android) or the Keychain (iOS).',
      'Do not use SharedPreferences, UserDefaults or AsyncStorage for tokens or passwords.',
      'Never create files readable by every app.',
    ],
  },
  M10: {
    name: 'Insufficient cryptography',
    plain: 'Data is encrypted with old algorithms (MD5, DES, ECB), with keys written in the code or with predictable random numbers.',
    define: 'Insufficient cryptography occurs when data is encrypted with old algorithms (MD5, DES, ECB), with keys written in the code or with predictable random numbers.',
    tips: [
      'Use AES-GCM or ChaCha20-Poly1305 and the platform’s cryptographic APIs.',
      'Generate keys in the Keystore/Keychain, never in the code.',
      'Use SecureRandom / SecRandomCopyBytes for random values.',
    ],
  },
};

export const OTHER_EN = (list) => ({
  name: 'Outside this list',
  official: `Not in the ${list}`,
  plain: `This problem does not match any category of the ${list}, but it is still a real risk worth fixing.`,
});

export const SEVERITY_EN = {
  critical: { label: 'Critical', plain: 'Fix immediately: it is easy to exploit and can do a lot of damage.' },
  high: { label: 'High', plain: 'Serious: it should be fixed before publishing.' },
  medium: { label: 'Medium', plain: 'Important: a fix should be planned.' },
  low: { label: 'Low', plain: 'Recommended improvement; limited risk.' },
  info: { label: 'Info', plain: 'Good practice; not a vulnerability.' },
};

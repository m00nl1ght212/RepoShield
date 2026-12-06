// English text for the rules in js/rules.js (same ids): title, what we found and how to fix it.
export const RULES_EN = {
  // ───────────── Secrets ─────────────
  'secret-aws': {
    title: 'Exposed secret: AWS access key',
    what: 'There is an Amazon Web Services (AWS) access key written in the code. Anyone who can see the repository can copy it and use the associated AWS account.',
    fix: ['Deactivate the key as soon as possible in the AWS console (under IAM) and create a new one.', 'Keep the new key out of the code: in an environment variable or in AWS Secrets Manager. If the application runs on AWS, it is better to give it an IAM role, so it will not need a key.', 'Remove the key from the Git history with a tool such as git filter-repo or BFG: even if it is deleted from the file, it remains in the earlier commits.'],
  },
  'secret-github': {
    title: 'Exposed secret: GitHub token',
    what: 'There is a GitHub personal token in the code. Whoever copies it can act on GitHub on behalf of its owner, with the permissions granted when it was created.',
    fix: ['Revoke the token in GitHub, under Settings, Developer settings, Personal access tokens.', 'If it is needed in a GitHub Actions workflow, store it as a repository secret; in the application, read it from an environment variable.', 'Remove the token from the Git history.'],
  },
  'secret-stripe': {
    title: 'Exposed secret: live Stripe secret key',
    what: 'There is a live-mode (not test) Stripe secret key in the code. Whoever copies it can operate the associated Stripe account.',
    fix: ['Generate a new key in the Stripe dashboard and deactivate the old one immediately.', 'Use the secret key only on the server, reading it from an environment variable. Only the publishable key should be in the browser or the app.', 'Remove the key from the Git history.'],
  },
  'secret-ai': {
    title: 'Exposed secret: API key for an AI service',
    what: 'There is a key for an artificial intelligence service, such as OpenAI or Anthropic, in the code. Whoever copies it can use the service with the associated account.',
    fix: ['Revoke the key in the provider’s dashboard and generate another one.', 'Call the service only from the server, reading the key from an environment variable.', 'Never put the key in code that runs in the browser or in a mobile app: anyone can see it there.'],
  },
  'secret-slack': {
    title: 'Exposed secret: Slack token',
    what: 'There is a Slack token in the code. Whoever copies it can access the workspace with that token’s permissions.',
    fix: ['Revoke the token in the Slack app settings and generate a new one.', 'Keep it in an environment variable or a secrets manager, never in the code.'],
  },
  'secret-google': {
    title: 'Google API key, possibly unrestricted',
    what: 'There is a Google API key in the code. Some, such as Firebase keys for the web, are public by design: the risk arises when the domains and services it can be used from are not restricted.',
    fix: ['In the Google Cloud Console, restrict the key to the project’s domain or app, and only to the services in use.', 'If the key was not meant to be public, generate another one and move it to the server.'],
  },
  'secret-private-key': {
    title: 'Exposed secret: private key in the repository',
    what: 'There is a private key (for a TLS certificate, SSH or signing) inside the repository. It is the piece that proves its owner’s identity, and it should only be on the machines that use it.',
    fix: ['Treat the key as compromised: generate a new one and revoke the old one wherever it is used.', 'Remove the file from the repository and from the Git history.', 'Add key file extensions, such as .pem and .key, to the .gitignore file so it does not happen again.'],
  },
  'secret-db-url': {
    title: 'Exposed secret: password in the database URL',
    what: 'The database connection address includes the username and password. Whoever reads it has everything needed to connect.',
    fix: ['Change the database password.', 'Read the connection address from an environment variable, for example DATABASE_URL.', 'Make sure the database cannot be reached from the Internet, only from the application.'],
  },
  'secret-hardcoded': {
    title: 'Exposed secret: credentials written in the code',
    what: 'There is a password or key written directly in the code. Anyone with access to the repository or a copy of it knows it.',
    fix: ['Change that password or key in the service where it is used.', 'Make the application read it from an environment variable instead of having it written down.', 'For local development, use a .env file that is not committed, and document the required variables in a .env.example without real values.'],
  },
  'secret-jwt': {
    title: 'Exposed secret: JWT session token',
    what: 'There is a session token (JWT) written in the code. Until it expires, it allows signing in as the user it belongs to.',
    fix: ['Check whether the token has expired. If not, invalidate it by changing the key used to sign tokens.', 'Do not keep real tokens in the code or in tests: in tests, generate fake tokens on the fly.'],
  },

  // ───────────── Injection ─────────────
  'inj-eval': {
    title: 'Code injection via eval()',
    what: 'The code uses eval(): if that text includes data written by a user, that user can give orders to the application.',
    fix: ['Remove eval(). There is almost always an alternative: to read data, JSON.parse (or json.loads in Python); to choose what to do, a list of allowed functions.', 'If it is essential, make sure it never receives data that comes from the user.'],
  },
  'inj-new-function': {
    title: 'Code injection via new Function()',
    what: 'The code uses new Function(), which turns text into code and runs it, just like eval(): if that text includes external data, whoever controls it can give orders to the application.',
    fix: ['Replace it with normal functions, or with a closed list of allowed functions to choose from.'],
  },
  'inj-sql-template': {
    title: 'SQL injection in a query built from a text template',
    what: 'The query is built by inserting variables into the SQL text itself. If any of them comes from the user, what they type can change the query.',
    fix: ['Use parameterized queries: write the query with placeholders and pass the values separately, so the database never mistakes them for instructions.', 'Or use an ORM or a query builder, such as Prisma, Sequelize or Knex, which handles this automatically.'],
  },
  'inj-sql-concat': {
    title: 'SQL injection in a concatenated query',
    what: 'The SQL query is built by joining pieces of text with variables. If any of them comes from the user, what they type can change the query.',
    fix: ['Use prepared statements with parameters instead of joining text.', 'In Java this is PreparedStatement; in C#, SqlParameter; in Python, passing the values as the second argument of execute.'],
  },
  'inj-sql-python': {
    title: 'SQL injection in a query built with an f-string or formatting',
    what: 'The SQL query is built with an f-string or text formatting (% or .format()). If any of the values comes from the user, what they type can change the query.',
    fix: ['Pass the values as parameters to execute instead of putting them inside the query text.', 'In Django, use the ORM, or the parameters option of raw() if hand-written SQL is needed.'],
  },
  'inj-sql-php': {
    title: 'SQL injection with request data ($_GET / $_POST)',
    what: 'Data the user sends in the address or in a form is inserted directly into the text of an SQL query, with no filtering.',
    fix: ['Use prepared statements with PDO or mysqli: the query has placeholders and the values are passed separately.', 'Also check the type of each value; for example, convert identifiers to numbers.'],
  },
  'inj-sql-php-concat': {
    title: 'SQL injection in a concatenated PHP query',
    what: 'The SQL query is built by joining text and PHP variables. If any of them comes from the user, what they type can change the query.',
    fix: ['Use prepared statements with PDO or mysqli and pass the values separately.'],
  },
  'inj-sql-php-interp': {
    title: 'SQL injection with PHP variables inside the query',
    what: 'The SQL query has PHP variables written inside the text itself. If any of them comes from the user, what they type can change the query.',
    fix: ['Use prepared statements with PDO or mysqli: write the query with placeholders and pass the values separately.'],
  },
  'inj-cmd-js': {
    title: 'Command injection in a concatenated command',
    what: 'An operating system command built by joining text and variables is executed. If any of them comes from the user, they can add their own commands.',
    fix: ['Use execFile or spawn, passing each argument separately and without a shell, so the values are never interpreted as commands.', 'Also check the values against a list of allowed options.'],
  },
  'inj-cmd-py-shell': {
    title: 'Command injection via subprocess with shell=True',
    what: 'A command is run with subprocess and the shell option enabled, which passes it through the system shell. If the command includes user data, that user can add their own commands.',
    fix: ['Remove the shell option and pass the command as a list, with each argument separate.', 'If the shell is essential, protect each value with shlex.quote.'],
  },
  'inj-cmd-py-os': {
    title: 'Command injection via os.system() or os.popen()',
    what: 'The code uses os.system() or os.popen(), which always pass the command through the system shell. If the command includes variable data, additional commands can be added.',
    fix: ['Replace it with subprocess.run, with the list of arguments kept separate and without a shell.'],
  },
  'inj-cmd-php': {
    title: 'Command injection with request data',
    what: 'Data the user sends in the address or in a form reaches a system command (exec, system, shell_exec…) directly, with no filtering.',
    fix: ['Do not run commands with user data. If it is essential, protect each value with escapeshellarg and only accept values from a closed list.'],
  },
  'inj-cmd-php-var': {
    title: 'Command injection in a concatenated PHP command',
    what: 'A command is run on the server by joining text and PHP variables. If any of them comes from the user, such as an IP entered in a form, that user can add their own commands.',
    fix: ['Protect each value with escapeshellarg before putting it in the command.', 'Check the value before using it; for example, that an IP address really is an IP address, with filter_var.', 'If PHP has a function that does the same thing, use it instead of an external command.'],
  },
  'inj-cmd-java': {
    title: 'Command injection via Runtime.exec()',
    what: 'System commands are run with Runtime.exec(). If the command is built with variable data, what is executed can be altered.',
    fix: ['Use ProcessBuilder, passing each argument separately.', 'Check the values against a list of allowed options.'],
  },
  'inj-cmd-go': {
    title: 'Command injection via the shell (sh -c)',
    what: 'A shell (sh -c, bash -c or cmd /c) is launched to run a command written as text. If that text includes user data, that user can add their own commands.',
    fix: ['Call the program directly with exec.Command, passing each argument separately and without a shell.'],
  },
  'inj-nosql': {
    title: 'NoSQL injection with the request body as a filter',
    what: 'User data is passed to the database (MongoDB or similar) as a search filter without validation. This allows query operators to be sent instead of values.',
    fix: ['Build the filter explicitly with the specific fields expected, and convert each value to text before using it.', 'Validate what arrives with a schema (for example with zod or Joi), or use a library such as express-mongo-sanitize.'],
  },
  'inj-regex-user': {
    title: 'Regular expression denial of service (ReDoS)',
    what: 'A regular expression is built from text the user writes. Some patterns take an extremely long time to evaluate, and each such request keeps the server busy.',
    fix: ['If only a text search is needed, use a plain search (for example, includes) instead of a regular expression.', 'If the regular expression is needed, escape the special characters in the user’s text first.'],
  },
  'inj-gha-script': {
    title: 'Command injection in GitHub Actions via an issue or PR title',
    what: 'The title or body of an issue or pull request, which anyone can write, is inserted directly into a command in the GitHub Actions workflow.',
    fix: ['Pass that value to the script through an environment variable and use the variable inside the command, instead of inserting the text directly into the script.'],
  },

  // ───────────── XSS ─────────────
  'xss-php-interp': {
    title: 'Reflected XSS: request data in the HTML without escaping',
    what: 'Data arriving through the address or a form is inserted into the page as-is, without first being turned into harmless text (known as “escaping”).',
    fix: ['Before showing the value, turn it into safe text with htmlspecialchars (specifying quotes and the UTF-8 encoding).'],
  },
  'xss-php-echo': {
    title: 'Reflected XSS: echo of request data without escaping',
    what: 'Data arriving through the address or a form is shown on the page without being neutralized. If it contains code, it runs in the browser of whoever opens the page.',
    fix: ['Always neutralize what is displayed, with htmlspecialchars.', 'Use a template engine that does it by default, such as Twig or Blade.'],
  },
  'xss-innerhtml': {
    title: 'DOM XSS via innerHTML',
    what: 'HTML is inserted into the page with innerHTML from variable data. If that data comes from the user, it can include code.',
    fix: ['If only text needs to be shown, use textContent instead of innerHTML.', 'If HTML needs to be shown, clean it first with a library such as DOMPurify.'],
  },
  'xss-insertadjacent': {
    title: 'DOM XSS via insertAdjacentHTML',
    what: 'HTML is inserted into the page with insertAdjacentHTML from variable content. If that content comes from the user, it can include code.',
    fix: ['Create the elements with createElement and set the text with textContent, or clean the HTML first with DOMPurify.'],
  },
  'xss-react': {
    title: 'XSS via dangerouslySetInnerHTML in React',
    what: 'dangerouslySetInnerHTML is used in React. React neutralizes everything it displays, but this option inserts the HTML as-is into that element.',
    fix: ['Avoid it whenever possible and show the content as normal text.', 'If HTML needs to be shown, clean it first with DOMPurify.'],
  },
  'xss-vue': {
    title: 'XSS via v-html in Vue',
    what: 'Vue’s v-html directive is used, which inserts the content into the page as-is, without neutralizing it. If it comes from the user, it can include code.',
    fix: ['Show the content with Vue’s normal interpolation, which turns it into safe text automatically.', 'If HTML needs to be shown, clean it first with DOMPurify.'],
  },
  'xss-document-write': {
    title: 'DOM XSS via document.write()',
    what: 'document.write() is used, which writes HTML directly into the page. If what it writes includes variable data, that data can include code; it is also an obsolete practice.',
    fix: ['Replace it by creating elements with createElement and textContent.'],
  },
  'xss-angular-bypass': {
    title: 'XSS by turning off Angular’s protection (bypassSecurityTrust)',
    what: 'An Angular function starting with bypassSecurityTrust is used. Angular automatically neutralizes what it displays, but this function tells it not to for that value.',
    fix: ['Remove the call and let Angular clean the content, or make sure that value never contains anything that comes from the user.'],
  },
  'xss-template-safe': {
    title: 'XSS by turning off template escaping (safe / mark_safe)',
    what: 'The template’s automatic protection, which neutralizes what is displayed, is turned off (with the safe filter or mark_safe). If that content includes user data, it can include code.',
    fix: ['Remove safe and mark_safe except for content fully controlled by the application.', 'If some HTML must be allowed, clean it first with a library such as nh3 or bleach.'],
  },
  'xss-ruby': {
    title: 'XSS by turning off Rails escaping (html_safe / raw)',
    what: 'Content is displayed with html_safe or raw. Rails neutralizes everything it displays, but these functions insert it as-is.',
    fix: ['Show the content the normal way, without html_safe or raw, or use sanitize, listing the allowed tags.'],
  },

  // ───────────── Access control ─────────────
  'ac-path-traversal-js': {
    title: 'Path traversal: file path chosen by the user',
    what: 'A file is opened whose name comes from the request. With a name that climbs up folders, files outside the intended folder can be reached.',
    fix: ['Keep only the file name (with path.basename) and check that the final path is still inside the allowed folder.', 'Better still: use identifiers and look the file up in a known list.'],
  },
  'ac-path-traversal-py': {
    title: 'Path traversal: file path chosen by the user',
    what: 'A file is opened with a name the user sends. With a name that climbs up folders, any file the application can read can be reached.',
    fix: ['Clean the name with Werkzeug’s secure_filename, or compare it with a list of allowed files.', 'Check with os.path.realpath that the final path is still inside the expected folder.'],
  },
  'ac-php-include': {
    title: 'File inclusion (LFI) with request data',
    what: 'A PHP file is loaded (include or require) whose name comes straight from the user, with no filtering.',
    fix: ['Use a fixed list of allowed pages and load only those; if another one is requested, show an error page.'],
  },
  'ac-php-include-var': {
    title: 'Possible file inclusion (LFI) via include with a variable',
    what: 'A PHP file is loaded (include or require) whose name is in a variable. If that variable can come from the user, the user decides which file is loaded.',
    fix: ['Before loading the file, check that its name is in a closed list of allowed files.'],
  },
  'ac-ssrf': {
    title: 'SSRF: the server fetches URLs the user chooses',
    what: 'The server downloads the address the user gives it. It can be asked for internal addresses that only the server can reach.',
    fix: ['Allow only domains from a closed list.', 'Block internal addresses, such as those of the local network or the cloud metadata service, and do not follow redirects.'],
  },
  'ac-open-redirect': {
    title: 'Open redirect to a URL the user chooses',
    what: 'The application redirects to the address that arrives in a parameter, without checking that it belongs to the website itself. A link that starts with the legitimate domain can end up on any other page.',
    fix: ['Redirect only to pages on the website itself or to a list of allowed destinations; if the destination is not valid, go to the home page.'],
  },
  'ac-csrf-disabled': {
    title: 'CSRF protection turned off',
    what: 'CSRF protection has been disabled; it checks that each action is really requested by the website itself.',
    fix: ['Keep the protection on for forms and for any request that uses session cookies.', 'If it is an API that authenticates with tokens in a header rather than cookies, turning it off may be correct, but document it.'],
  },
  'ac-firebase-open': {
    title: 'Broken access control: Firebase rules open to everyone',
    what: 'The Firebase security rules allow anyone, without signing in, to read or modify all the data.',
    fix: ['Require the user to be logged in and allow them to read and write only their own data.', 'Test the rules with the Firebase simulator before publishing them.'],
  },
  'ac-public-bucket': {
    title: 'Broken access control: public storage bucket',
    what: 'A cloud storage space (a bucket) is configured as public. Anyone on the Internet can see its files and, in some cases, modify them.',
    fix: ['Make it private and turn on the public access block the provider offers.', 'To share a specific file, use signed links that expire.'],
  },
  'ac-chmod-777': {
    title: 'Excessive file permissions (chmod 777)',
    what: 'Read, write and execute permissions are granted to every user on the system (permissions 777). Any program on the machine can modify those files, not just the application.',
    fix: ['Grant only the minimum permissions: the usual is 644 for files and 755 for folders, with the application’s user as the owner.'],
  },
  'ac-gha-permissions': {
    title: 'Excessive permissions in GitHub Actions (write-all)',
    what: 'The GitHub Actions workflow has write permission over the whole repository. Any piece that runs in it (third-party actions, dependencies, scripts) inherits that permission.',
    fix: ['Declare in the workflow only the permissions it needs; read access to the contents is usually enough.'],
  },

  // ───────────── Configuration ─────────────
  'cfg-cors-any': {
    title: 'Misconfigured CORS: accepts any origin',
    what: 'The API allows any web page to read its responses from the browser. If it also uses session cookies, another website could read users’ data.',
    fix: ['List the exact domains that may call the API.', 'Never combine allowing any origin with sending cookies or credentials.'],
  },
  'cfg-cors-default': {
    title: 'CORS open by default: cors() without options',
    what: 'CORS is enabled without any configuration, which allows any website to read the API’s responses. For a public API this may be intended, but it is worth reviewing.',
    fix: ['List the domains the API may be called from.'],
  },
  'cfg-flask-debug': {
    title: 'Flask debug mode on: remote console exposed',
    what: 'The Flask server starts in debug mode. That mode includes a console from which Python code can be run on the server.',
    fix: ['Remove the debug option from the code and turn it on only in development, with the FLASK_DEBUG environment variable.', 'In production, use a server built for it, such as gunicorn.'],
  },
  'cfg-debug-true': {
    title: 'Debug mode on',
    what: 'Debug mode is enabled. With it, errors show the code, the paths and sometimes the application’s configuration to anyone who triggers them.',
    fix: ['Make debug mode depend on an environment variable, and make sure it is off in production.'],
  },
  'cfg-allowed-hosts': {
    title: 'Host header poisoning: ALLOWED_HOSTS left open',
    what: 'Django accepts requests addressed to any domain and uses it to build links, such as the one in the password reset email.',
    fix: ['Put only the application’s real domains in ALLOWED_HOSTS.'],
  },
  'cfg-cookie-insecure': {
    title: 'Session cookies without HttpOnly, Secure or SameSite',
    what: 'The session cookies do not have the browser protections enabled (HttpOnly, Secure, SameSite).',
    fix: ['Turn on httpOnly (so the page’s code cannot read them), secure (so they only travel encrypted) and sameSite (so other websites cannot send them) for the session cookies.'],
  },
  'cfg-dir-listing': {
    title: 'Directory listing turned on',
    what: 'The web server has this feature enabled: anyone can see and download everything in folders without an index page.',
    fix: ['Turn off folder listing: in nginx with the autoindex option and in Apache with the Indexes option.'],
  },
  'cfg-docker-privileged': {
    title: 'Privileged Docker container: no isolation',
    what: 'A Docker container runs in privileged mode. In that mode almost all isolation between the container and the server hosting it disappears.',
    fix: ['Remove privileged mode and grant only the specific capabilities needed.'],
  },
  'cfg-open-ssh': {
    title: 'Admin port exposed to the Internet',
    what: 'A firewall rule allows connections from anywhere on the Internet to an administration port: remote access (SSH), remote desktop or a database.',
    fix: ['Limit access to a specific IP or network, for example through a VPN or a jump server, instead of opening it to the whole Internet.'],
  },
  'cfg-php-errors': {
    title: 'Information leak: PHP displays errors (display_errors)',
    what: 'PHP shows errors on the visitor’s screen, with paths, queries and other internal details of the application.',
    fix: ['In production, turn off display_errors and turn on log_errors, so errors are saved in the server log and not shown.'],
  },

  // ───────────── Cryptography ─────────────
  'crypto-tls-off': {
    title: 'TLS certificate verification turned off',
    what: 'Certificate checking has been disabled for encrypted connections. The application no longer verifies that the server is who it claims to be.',
    fix: ['Remove that option: certificate checks must always be on.', 'If custom certificates are used, tell the application which certificate authority to trust instead of turning off the check.'],
  },
  'crypto-weak-hash': {
    title: 'Weak hash: MD5 or SHA-1',
    what: 'MD5 or SHA-1 is used, two algorithms considered broken: they can be forged and, if used to store passwords, they are reversed very quickly.',
    fix: ['To store passwords, use bcrypt, scrypt or Argon2.', 'To check that a file or piece of data has not changed, use SHA-256 or stronger.', 'If it is only used for something unimportant, such as naming a cache file, this warning can be ignored.'],
  },
  'crypto-weak-cipher': {
    title: 'Weak encryption: DES, RC4 or ECB mode',
    what: 'An old encryption algorithm (such as DES or RC4) or an insecure mode (ECB) is used.',
    fix: ['Use AES-256 in GCM mode, or ChaCha20-Poly1305, with a different random value for each message.', 'In Node.js, use createCipheriv instead of createCipher.'],
  },
  'crypto-weak-random': {
    title: 'Predictable randomness in security values',
    what: 'Values for something security-related (a token, a code or a password) are generated with a generator whose results can be predicted.',
    fix: ['In JavaScript, use crypto.randomUUID or crypto.getRandomValues.', 'In Python, use the secrets module.', 'In Java, use SecureRandom; in PHP, random_bytes or random_int.'],
  },
  'crypto-http': {
    title: 'Unencrypted traffic: http:// address',
    what: 'An address starting with http, without the “s”, is used, so whatever is sent through it is not encrypted.',
    fix: ['Change the address to use https.', 'On the server, turn on HSTS to force the encrypted connection every time.'],
  },

  // ───────────── Authentication ─────────────
  'auth-jwt-none': {
    title: 'JWT authentication bypass: the “none” algorithm is accepted',
    what: 'JWT token checking accepts the «none» algorithm, that is, unsigned tokens. Anyone can create a token with whatever content they want.',
    fix: ['State explicitly which signing algorithms are accepted (for example, only HS256 or RS256) and exclude “none”.'],
  },
  'auth-jwt-noverify': {
    title: 'JWT authentication bypass: signature not verified',
    what: 'The token’s content is read without checking that it is authentic, or expired tokens are accepted.',
    fix: ['Always check the token’s signature and expiry date before trusting what it says.', 'In Node.js, use jwt.verify instead of jwt.decode.'],
  },
  'auth-jwt-decode-js': {
    title: 'JWT authentication bypass: jwt.decode() without jwt.verify()',
    what: 'jwt.decode() is used, which only reads the token without checking the signature, and jwt.verify() does not appear in this file. If what is read decides permissions, it can be forged.',
    fix: ['Use jwt.verify, with the secret key, before trusting the token’s content.'],
  },
  'auth-jwt-weak-secret': {
    title: 'JWT signed with a weak or hard-coded secret',
    what: 'Tokens are signed with a short key or one written in the code. With that key, anyone can create valid tokens for any user.',
    fix: ['Use a long, random key, at least 32 characters, and read it from an environment variable.'],
  },
  'auth-default-creds': {
    title: 'Default credentials (admin/admin)',
    what: 'There are credentials of this kind in the code, such as the username «admin» with the password «admin». They are the first thing an attacker tries.',
    fix: ['Remove the default credentials and require a strong password to be created during installation or on first login.'],
  },

  // ───────────── Integrity ─────────────
  'int-pickle': {
    title: 'Insecure deserialization via pickle',
    what: 'Data is loaded with pickle, a Python format that runs code when read: if the file comes from outside, whoever prepared it decides what runs.',
    fix: ['Use JSON to exchange data.', 'Load with pickle only files generated by the application itself and stored in a trusted place.'],
  },
  'int-yaml': {
    title: 'Insecure deserialization via yaml.load()',
    what: 'yaml.load() is used without the safe loader. A crafted YAML file can create arbitrary Python objects and run code when loaded.',
    fix: ['Use yaml.safe_load instead.'],
  },
  'int-php-unserialize': {
    title: 'Insecure deserialization via unserialize()',
    what: 'unserialize() is used with data that may come from the user. This allows crafted objects whose code runs when they are loaded.',
    fix: ['Use json_decode for data that comes from outside.', 'If unserialize is essential, turn off class creation with the allowed_classes option.'],
  },
  'int-java-deser': {
    title: 'Insecure deserialization of Java objects (ObjectInputStream)',
    what: 'Serialized Java objects are read (ObjectInputStream). With untrusted data, this allows code to run when they are loaded.',
    fix: ['Use JSON (for example, with Jackson and without default typing) for data from outside.', 'If objects must be deserialized, apply a filter with the list of allowed classes.'],
  },
  'int-node-serialize': {
    title: 'Insecure deserialization via node-serialize',
    what: 'An insecure serialization library is used, such as node-serialize or serialize-to-js, which runs the functions included in the data when loading it.',
    fix: ['Replace it with JSON.parse and JSON.stringify.'],
  },
  'int-sri': {
    title: 'External script without integrity verification (SRI)',
    what: 'The page loads JavaScript from another server (a CDN) without the integrity attribute. If that file changes, the website runs the new version.',
    fix: ['Add the integrity attribute with the file’s fingerprint, and the crossorigin attribute, to the script tag; most CDNs provide the value ready-made.', 'Or download the library and serve it from the site’s own domain.'],
  },
  'int-gha-unpinned': {
    title: 'Supply chain: GitHub actions not pinned to a commit',
    what: 'The GitHub Actions workflow uses third-party actions by a tag, such as v1 or main. That tag can be moved to point at other code at any time.',
    fix: ['Pin each action to the full fingerprint (SHA) of a commit, and leave the version in a comment to identify it.', 'Dependabot can keep those fingerprints up to date.'],
  },
  'int-gha-prt': {
    title: 'Supply chain: pull_request_target runs code from the PR',
    what: 'The workflow runs on the pull_request_target event, which has the repository’s permissions and secrets, but checks out and runs the code of an external pull request, which anyone can open.',
    fix: ['Use the pull_request event, without target, to run untrusted code.', 'If pull_request_target is needed, do not check out or run the pull request’s code in that workflow.'],
  },
  'docker-add-url': {
    title: 'Supply chain: ADD downloads files without verifying them',
    what: 'The Dockerfile downloads a file from the Internet with ADD, without checking its checksum.',
    fix: ['State the file’s expected fingerprint with ADD’s checksum option, or download it with curl and check its fingerprint before using it.'],
  },
  'docker-latest': {
    title: 'Supply chain: base image without a fixed version (latest)',
    what: 'The Dockerfile’s base image uses «latest» or has no version. Each build of the image may get a different base.',
    fix: ['Specify a concrete version of the base image and, if possible, its fingerprint too.'],
  },
  'docker-secret-env': {
    title: 'Exposed secret: key baked into the Docker image (ENV / ARG)',
    what: 'The Dockerfile stores a password or key in ENV or ARG. It stays recorded inside the image, in its metadata and layers.',
    fix: ['Pass secrets when the container starts, as environment variables or with Docker or Kubernetes secrets.', 'If they are needed while building the image, use Docker build secrets, which are not baked into it.'],
  },

  // ───────────── Logging and errors ─────────────
  'log-sensitive': {
    title: 'Sensitive data in the logs',
    what: 'Passwords, tokens or card data appear to be written to the application’s logs. Anyone with access to those logs, including outside the team, can see them.',
    fix: ['Do not log sensitive values; log only that the event happened, for example “failed login for such-and-such user”.', 'If whole objects are logged, configure the logging system to hide sensitive fields.'],
  },
  'exc-empty-catch': {
    title: 'Error silently ignored (empty catch)',
    what: 'When an error occurs, the code catches it and does nothing with it: it neither logs nor reports it.',
    fix: ['At the very least, write the error to the log.', 'Decide what should happen in that case: retry, show the user a general message or deny the operation.'],
  },
  'exc-bare-except': {
    title: 'Errors ignored without distinction (bare except)',
    what: 'An untyped «except:» block ignores any error without telling them apart, including that of a security check.',
    fix: ['Catch only the expected type of error and log it, for example with logging.exception.'],
  },
  'exc-stack-leak': {
    title: 'Information leak: error details sent to the user',
    what: 'When there is an error, all its technical details are sent to the browser: file paths, libraries and versions.',
    fix: ['Show the user a general message, such as “Something went wrong”, and keep the details only in the server logs.'],
  },

  // ───────────── Mobile ─────────────
  'mob-android-debuggable': {
    title: 'Debuggable Android app (android:debuggable)',
    what: 'The Android manifest marks the app as debuggable (android:debuggable). Anyone with the phone connected to a computer can inspect it.',
    fix: ['Remove the debuggable attribute from the manifest: Gradle already turns it on only in debug builds.', 'Check that the published version is built in release mode.'],
  },
  'mob-android-backup': {
    title: 'Data extraction via backups (allowBackup)',
    what: 'The app allows its private data to be included in the phone’s backups (allowBackup).',
    fix: ['Turn off allowBackup in the manifest, or define backup rules that leave sensitive data out.'],
  },
  'mob-android-cleartext': {
    title: 'Unencrypted traffic allowed on Android (cleartext)',
    what: 'The app allows unencrypted connections (http). What it sends and receives over them, passwords and sessions included, travels as-is.',
    fix: ['Remove the cleartext traffic permission from the manifest and use only https addresses.', 'If a specific domain needs it, such as a local test server, allow it only for that domain in the network security configuration.'],
  },
  'mob-android-provider-exported': {
    title: 'ContentProvider exported without permissions',
    what: 'There is a ContentProvider reachable by any app on the phone, without any permission.',
    fix: ['If only the app itself uses it, mark it as not exported.', 'If other apps from the same developer need it, protect it with signature-level permissions, which only apps signed with the same key have.'],
  },
  'mob-webview-js-bridge': {
    title: 'WebView with a JavaScript bridge (addJavascriptInterface)',
    what: 'There is a WebView that lets the loaded page’s JavaScript call app functions (with addJavascriptInterface). Any page loaded in it can use those functions.',
    fix: ['Load only the app’s own content in that WebView, over https.', 'Expose as few functions as possible and check the data they receive.', 'Consider using addWebMessageListener, which allows stating which pages messages are accepted from.'],
  },
  'mob-webview-file-access': {
    title: 'WebView with access to local files',
    what: 'There is a WebView that allows pages opened from a file to read other app files or send data to any website.',
    fix: ['Remove that option, which is off by default.', 'To show local content, use WebViewAssetLoader, which serves it as if it were a secure website.'],
  },
  'mob-world-readable': {
    title: 'Insecure storage: files readable by every app',
    what: 'A file or preferences are created with permissions that let any other app on the phone read or modify them (MODE_WORLD_READABLE or MODE_WORLD_WRITEABLE).',
    fix: ['Use private mode (MODE_PRIVATE).', 'To share a file with other apps, use a FileProvider with temporary permissions.'],
  },
  'mob-ssl-error-proceed': {
    title: 'WebView that ignores TLS certificate errors',
    what: 'There is a WebView that carries on even when the server’s certificate is invalid (handler.proceed()), without checking that the loaded website is the genuine one.',
    fix: ['Cancel the connection when there is a certificate error, or simply do not override onReceivedSslError.', 'If a custom certificate is used for testing, set it up in the network security configuration, for debug builds only.'],
  },
  'mob-trust-all-certs': {
    title: 'TLS certificate verification overridden in the code',
    what: 'The code accepts any certificate or any server name on encrypted connections. The connection looks secure, but it does not verify who it is talking to.',
    fix: ['Remove the custom validation (the TrustManager, the HostnameVerifier or the certificate callback) and use the system’s.', 'If a custom certificate must be trusted, add it in Android’s or iOS’s network security configuration, or use certificate pinning.'],
  },
  'mob-ios-ats': {
    title: 'App Transport Security turned off on iOS',
    what: 'The Info.plist file disables App Transport Security (NSAllowsArbitraryLoads), so the app can connect unencrypted or with weak encryption. Apple also requires a justification in review.',
    fix: ['Remove the NSAllowsArbitraryLoads option and use only https addresses.', 'If a specific domain needs it, add an exception just for that domain.'],
  },
  'mob-insecure-storage': {
    title: 'Insecure storage: token or password unencrypted',
    what: 'Something that looks like a token or password is stored in unencrypted phone storage (SharedPreferences, UserDefaults or AsyncStorage), which in practice is a text file.',
    fix: ['On Android, use EncryptedSharedPreferences or the Android Keystore.', 'On iOS, store it in the Keychain.', 'In Flutter, use flutter_secure_storage; in React Native, react-native-keychain or expo-secure-store.'],
  },
  'mob-ios-keychain-always': {
    title: 'Insecure storage: Keychain readable while the phone is locked',
    what: 'Data is stored in the Keychain with an option (kSecAttrAccessibleAlways) that allows reading it even when the phone is locked. Apple considers it deprecated as insecure.',
    fix: ['Use the option that only allows reading it while the phone is unlocked and on that device (WhenUnlockedThisDeviceOnly), or AfterFirstUnlockThisDeviceOnly if the app needs access in the background.'],
  },
  'mob-no-obfuscation': {
    title: 'Android app without obfuscation (minifyEnabled off)',
    what: 'The app is built without shrinking or obfuscating the code (minifyEnabled off). Decompiling it gives back code very close to the original.',
    fix: ['Turn on minifyEnabled in the release build and review the ProGuard or R8 rules.', 'If the warning points at the debug configuration, it can be ignored.'],
  },

  // ───────────── API ─────────────
  'api-mass-assign-js': {
    title: 'Mass assignment: the whole request is saved',
    what: 'Everything that arrives in the request body is saved to the database, without choosing which fields are accepted.',
    fix: ['Copy only the fields the user may change, one by one.', 'Validate the request body with a schema that drops unknown fields (with zod, Joi or class-validator).'],
  },
  'api-mass-assign-rails': {
    title: 'Mass assignment: params.permit!',
    what: 'permit! is used on the parameters, which disables Rails’ protection against this flaw: any field the user sends is saved.',
    fix: ['List with permit the fields that may be changed.'],
  },
  'api-mass-assign-php': {
    title: 'Mass assignment: model without a list of allowed fields',
    what: 'The model accepts any field the user sends, because it has no list of allowed fields. Fields such as the role could be added to the request.',
    fix: ['Define in the model the list of fields that can be filled (the fillable property) instead of leaving them all open.', 'Save only the validated data, or the specific fields expected, instead of everything that arrives in the request.'],
  },
  'api-serializer-all-fields': {
    title: 'Excessive data exposure: serializer with __all__',
    what: 'The serializer or form uses all the model’s fields (__all__). The API will return and accept any field, including those added in the future, such as password hashes or permissions.',
    fix: ['List the fields to expose.', 'Mark as read-only those the user should not be able to change.'],
  },
  'api-unbounded-limit': {
    title: 'Unrestricted resource consumption: page size chosen by the user',
    what: 'The number of results the API returns is decided by the caller, with no maximum. Millions of results could be requested in a single request.',
    fix: ['Set a reasonable maximum, for example 100 results per page, and a default.', 'For very large listings, use cursor pagination.'],
  },
  'api-graphql-introspection': {
    title: 'GraphQL introspection turned on',
    what: 'Introspection is enabled on the API: anyone can obtain the list of its queries, operations and fields, including internal ones.',
    fix: ['Turn on introspection only in development.'],
  },
  'api-admin-no-auth': {
    title: 'Broken access control: admin route without a check',
    what: 'There is an administration route that, in this file, goes through no check that the user is an administrator.',
    fix: ['Add a check to the route that the user is logged in and has the administrator role.', 'Or, better, protect all routes that start with admin in one place.'],
  },
  'api-bola-js': {
    title: 'IDOR: record looked up by id without checking the owner',
    what: 'The API looks up a record (an order, an invoice, a message) by the number in the address, and no check that it belongs to the user is visible in this file.',
    fix: ['Look up the record filtering also by the user making the request.', 'Or check that it belongs to them before returning it, and answer as if it did not exist if it is not theirs.'],
  },
  'api-bola-py': {
    title: 'IDOR: record looked up by id without checking the owner',
    what: 'The API looks up a record (an order, an invoice, a message) by the number the user sends, and no check that it belongs to them is visible in this file.',
    fix: ['Look up the record filtering also by the user making the request.', 'In Django REST Framework, filter the queryset by the user or use object-level permissions.'],
  },

  // ───────────── Files in the repository ─────────────
  'file-env': {
    title: 'Exposed secret: .env file in the repository',
    what: 'There is a .env file committed to the repository. These files usually hold the application’s passwords and keys, and anyone with access to the repository can open it.',
    fix: ['Remove the file from the repository and add it to .gitignore.', 'Change all the keys it contained: treat them as compromised.', 'Commit a .env.example instead, with the variable names but no real values.'],
  },
  'file-key': {
    title: 'Exposed secret: private key file',
    what: 'The repository contains a file that normally holds a private key: for SSH, a certificate or signing.',
    fix: ['Check what it contains. If it is a real key, revoke it and generate another one.', 'Remove the file from the history and add its extension to .gitignore.'],
  },
  'file-credentials': {
    title: 'Exposed secret: credentials file',
    what: 'There is a file that usually holds usernames, passwords or access tokens for services.',
    fix: ['Review its contents and, if there are real credentials, revoke them.', 'Remove the file from the repository and add it to .gitignore.'],
  },
  'file-db': {
    title: 'Data leak: database copy in the repository',
    what: 'There is a database or a backup inside the repository. It may contain users’ personal data or passwords.',
    fix: ['Remove the file from the repository and from its history.', 'If it contained real data, assess whether it must be reported under data protection law (such as the GDPR).', 'For tests, use made-up data.'],
  },
};

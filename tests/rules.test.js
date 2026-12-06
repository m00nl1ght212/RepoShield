// Pruebas de las reglas: cada caso indica qué reglas DEBEN saltar y cuáles NO.
// Se ejecutan en el navegador abriendo tests/index.html (o con tests/run_browser_tests.py).
import { loadEngine } from '../js/engine.js';
import { scanFile, scanPaths, scanRepo, summarize, detectProfile, detectionFiles, isLargeCode, pathKind, rangeAllows, scopeOf, filterByTypes, parseTypes, depFindings } from '../js/scanner.js';
import { classify, STANDARDS } from '../js/owasp.js';
import { parseManifests, isManifest, isScannableManifest, swiftName } from '../js/deps.js';
import { parseRepoInput, parseTarget, repoLinks } from '../js/github.js';
import { RULES, FILE_RULES } from '../js/rules.js';
import { EXPLAIN, STORY, PLAIN, DEFINE, explainFor, termFor, whatOf, CHECK } from '../js/explain.js';
import { applySuppressions, parseConfig, globToRe } from '../js/suppress.js';
import { RULES_EN } from '../js/en/rules.js';
import { STORY_EN, PLAIN_EN, DEFINE_EN, CHECK_EN, CWE_EN, CODE_EN } from '../js/en/explain.js';
import { CATS_EN } from '../js/en/owasp.js';
import { setLang, lang as uiLang } from '../js/i18n.js';

const CASES = [
  // Secretos
  ['config.js', 'const k = "AKIAIOSFODNN7ABCDEFG";', ['secret-aws']],
  ['config.js', 'const k = "AKIAIOSFODNN7EXAMPLE";', [], ['secret-aws']],
  ['a.py', 'TOKEN = "ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789"', ['secret-github']],
  ['a.js', 'stripe("sk_live_51HxYzAbCdEfGhIjKlMnOpQr")', ['secret-stripe']],
  ['a.ts', 'const openai = "sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcd";', ['secret-ai']],
  ['key.txt', '-----BEGIN RSA PRIVATE KEY-----\nMIIE...', [], ['secret-private-key']], // .txt no se analiza
  ['deploy/key.yml', 'key: |\n  -----BEGIN OPENSSH PRIVATE KEY-----', ['secret-private-key']],
  ['db.js', 'const url = "postgres://admin:S3cr3tP4ss@db.example.com:5432/app";', ['secret-db-url']],
  ['db.js', 'const url = "postgres://user:password@localhost/app";', [], ['secret-db-url']],
  ['settings.py', 'SECRET_KEY = "django-insecure-8f7a6sd5f4as3d2f1"', ['secret-hardcoded']],
  ['settings.py', 'SECRET_KEY = os.environ["SECRET_KEY"]', [], ['secret-hardcoded']],
  ['login.js', 'const password = "your-password-here";', [], ['secret-hardcoded']],
  ['src/locales/es.json', '{"password": "Contraseña"}', [], ['secret-hardcoded']],
  ['.env', 'API_SECRET=q8Zt4vLr9Xw2Ny7Kp3Hs6Bd1Fj5Gm0Tc', ['secret-entropy']],
  ['app.js', 'const apiKey = process.env.API_KEY;', [], ['secret-entropy', 'secret-hardcoded']],

  // Inyección
  ['a.js', 'const r = eval(userInput);', ['inj-eval']],
  ['train.py', 'model.eval()', [], ['inj-eval']],
  ['a.js', 'db.query(`SELECT * FROM users WHERE id = ${req.params.id}`)', ['inj-sql-template']],
  ['a.js', 'db.query("SELECT * FROM users WHERE id = $1", [id])', [], ['inj-sql-template', 'inj-sql-concat']],
  ['a.java', 'String q = "SELECT * FROM users WHERE name = \'" + name + "\'";', ['inj-sql-concat']],
  ['a.py', 'cursor.execute(f"SELECT * FROM users WHERE id = {uid}")', ['inj-sql-python']],
  ['a.py', 'cursor.execute("SELECT * FROM users WHERE id = %s", (uid,))', [], ['inj-sql-python']],
  ['a.php', '$r = mysqli_query($conn, "SELECT * FROM u WHERE id=" . $_GET["id"]);', ['inj-sql-php']],
  ['a.js', 'exec(`ls ${req.query.dir}`)', ['inj-cmd-js']],
  ['a.py', 'subprocess.run(cmd, shell=True)', ['inj-cmd-py-shell']],
  ['a.py', 'os.system("ping " + host)', ['inj-cmd-py-os']],
  ['a.php', 'system("ping " . $_GET["ip"]);', ['inj-cmd-php']],
  ['a.js', 'el.innerHTML = userComment;', ['xss-innerhtml']],
  ['a.js', 'el.innerHTML = "<b>Hola</b>";', [], ['xss-innerhtml']],
  ['a.jsx', '<div dangerouslySetInnerHTML={{ __html: html }} />', ['xss-react']],
  ['a.jsx', 'import DOMPurify from "dompurify";\n<div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(html) }} />', [], ['xss-react']],
  ['a.php', '<?php echo $_GET["name"]; ?>', ['xss-php-echo']],
  ['a.js', 'User.findOne(req.body, cb)', ['inj-nosql']],
  ['.github/workflows/ci.yml', 'on: issues\njobs:\n  a:\n    steps:\n      - run: echo "${{ github.event.issue.title }}"', ['inj-gha-script']],
  ['// comentado.js', '// el.innerHTML = userComment;', [], ['xss-innerhtml']],

  // Control de acceso
  ['a.js', 'res.sendFile(req.query.file)', ['ac-path-traversal-js']],
  ['a.php', 'include($_GET["page"] . ".php");', ['ac-php-include']],
  ['a.js', 'const r = await axios.get(req.query.url);', ['ac-ssrf']],
  ['a.js', 'res.redirect(req.query.next)', ['ac-open-redirect']],
  ['views.py', '@csrf_exempt\ndef pay(request): pass', ['ac-csrf-disabled']],
  ['firestore.rules', 'allow read, write: if true;', [], []],
  ['database.rules.json', '{ "rules": { ".read": true, ".write": true } }', ['ac-firebase-open']],
  ['main.tf', 'resource "aws_s3_bucket_acl" "b" { acl = "public-read" }', ['ac-public-bucket']],

  // Configuración
  ['server.js', 'app.use(cors({ origin: "*", credentials: true }))', ['cfg-cors-any']],
  ['app.py', 'app.run(host="0.0.0.0", debug=True)', ['cfg-flask-debug']],
  ['settings.py', 'DEBUG = True', ['cfg-debug-true']],
  ['settings.py', "ALLOWED_HOSTS = ['*']", ['cfg-allowed-hosts']],
  ['docker-compose.yml', 'services:\n  app:\n    privileged: true', ['cfg-docker-privileged']],

  // Criptografía
  ['a.js', 'https.request({ rejectUnauthorized: false })', ['crypto-tls-off']],
  ['a.py', 'requests.get(url, verify=False)', ['crypto-tls-off']],
  ['a.js', 'const h = crypto.createHash("md5").update(password).digest("hex");', ['crypto-weak-hash']],
  ['a.py', 'cipher = AES.new(key, AES.MODE_ECB)', ['crypto-weak-cipher']],
  ['a.js', 'const resetToken = Math.random().toString(36);', ['crypto-weak-random']],
  ['a.js', 'const x = Math.random() * width;', [], ['crypto-weak-random']],
  ['a.js', 'fetch("http://api.miempresa.com/v1/users")', ['crypto-http']],
  ['a.js', 'fetch("http://localhost:3000/api")', [], ['crypto-http']],

  // Autenticación
  ['a.py', 'jwt.decode(token, options={"verify_signature": False})', ['auth-jwt-noverify']],
  ['a.js', 'jwt.verify(token, key, { algorithms: ["none"] })', ['auth-jwt-none']],
  ['a.js', 'const p = jwt.decode(token); if (p.admin) {}', ['auth-jwt-decode-js']],
  ['a.js', 'jwt.verify(t, k); const p = jwt.decode(token);', [], ['auth-jwt-decode-js']],
  ['a.js', 'jwt.sign(payload, "secret")', ['auth-jwt-weak-secret']],

  // Integridad
  ['a.py', 'data = pickle.loads(request.data)', ['int-pickle']],
  ['a.py', 'cfg = yaml.load(f)', ['int-yaml']],
  ['a.py', 'cfg = yaml.load(f, Loader=yaml.SafeLoader)', [], ['int-yaml']],
  ['a.php', '$o = unserialize($_COOKIE["data"]);', ['int-php-unserialize']],
  ['index.html', '<script src="https://cdn.jsdelivr.net/npm/lodash@4.17.15/lodash.min.js"></script>', ['int-sri']],
  ['index.html', '<script src="https://cdn.jsdelivr.net/npm/x@1/x.js" integrity="sha384-abc" crossorigin="anonymous"></script>', [], ['int-sri']],
  ['.github/workflows/ci.yml', 'steps:\n  - uses: actions/checkout@v4\n  - uses: someone/deploy-action@v2', ['int-gha-unpinned']],
  ['Dockerfile', 'FROM node:latest\nENV DB_PASSWORD=supersecret123\nADD https://x.com/a.tgz /a', ['docker-latest', 'docker-secret-env', 'docker-add-url']],
  ['Dockerfile', 'FROM node:22-alpine\nUSER node', [], ['docker-latest']],

  // Registros y excepciones
  ['a.js', 'console.log("login", user, password);', ['log-sensitive']],
  ['a.js', 'console.log("Password is incorrect");', [], ['log-sensitive']],
  ['a.js', 'try { x() } catch (e) {}', ['exc-empty-catch']],
  ['a.py', 'try:\n    x()\nexcept:\n    pass', ['exc-bare-except']],
  ['a.js', 'app.use((err, req, res, next) => res.status(500).send(err.stack))', ['exc-stack-leak']],

  // Resto de reglas
  ['a.js', 'const slack = "xoxb-1234567890-abcdefghij";', ['secret-slack']],
  ['a.js', 'const g = "AIzaSyA1b2C3d4E5f6G7h8I9j0KlMnOpQrStUvW";', ['secret-google']],
  ['a.test.js', 'const t = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U";', ['secret-jwt']],
  ['a.js', 'const f = new Function("a", body);', ['inj-new-function']],
  ['a.php', '$sql = "SELECT * FROM users WHERE id = " . $id;', ['inj-sql-php-concat']],
  ['a.php', '$query = "SELECT first_name FROM users WHERE user_id = \'$id\';";', ['inj-sql-php-interp']],
  ['a.php', '$cmd = shell_exec( \'ping  -c 4 \' . $target );', ['inj-cmd-php-var']],
  ['a.php', '$cmd = shell_exec("ping " . escapeshellarg($target));', [], ['inj-cmd-php-var']],
  ['a.php', '$html .= "<pre>Hello {$_GET[\'name\']}</pre>";', ['xss-php-interp']],
  ['a.php', '$file = $_GET["page"];\ninclude($file);', ['ac-php-include-var']],
  ['A.java', 'Runtime.getRuntime().exec("ping " + host);', ['inj-cmd-java']],
  ['a.go', 'exec.Command("sh", "-c", userCmd)', ['inj-cmd-go']],
  ['a.js', 'el.insertAdjacentHTML("beforeend", html)', ['xss-insertadjacent']],
  ['A.vue', '<div v-html="comment"></div>', ['xss-vue']],
  ['a.js', 'document.write(location.hash)', ['xss-document-write']],
  ['a.ts', 'this.s.bypassSecurityTrustHtml(v)', ['xss-angular-bypass']],
  ['page.html', '<p>{{ bio|safe }}</p>', ['xss-template-safe']],
  ['a.erb', '<%= raw(@user.bio) %>', ['xss-ruby']],
  ['a.js', 'const re = new RegExp(req.query.q)', ['inj-regex-user']],
  ['a.py', 'return send_file(request.args.get("f"))', ['ac-path-traversal-py']],
  ['setup.sh', 'chmod -R 777 /var/www', ['ac-chmod-777']],
  ['.github/workflows/ci.yml', 'permissions: write-all', ['ac-gha-permissions']],
  ['a.js', 'app.use(cors())', ['cfg-cors-default']],
  ['a.js', 'res.cookie("sid", id, { httpOnly: false })', ['cfg-cookie-insecure']],
  ['nginx.conf', 'location / { autoindex on; }', ['cfg-dir-listing']],
  ['main.tf', 'ingress {\n  from_port = 22\n  to_port = 22\n  cidr_blocks = ["0.0.0.0/0"]\n}', ['cfg-open-ssh']],
  ['a.php', 'ini_set("display_errors", "1");', ['cfg-php-errors']],
  ['config.yml', 'username: "admin"\nlogin: { user: "admin", password: "admin" }', ['auth-default-creds']],
  ['A.java', 'ObjectInputStream in = new ObjectInputStream(sock.getInputStream());', ['int-java-deser']],
  ['a.js', 'const s = require("node-serialize");', ['int-node-serialize']],
  // Apps móviles
  ['app/src/main/AndroidManifest.xml', '<application android:debuggable="true" android:allowBackup="true" android:usesCleartextTraffic="true">', ['mob-android-debuggable', 'mob-android-backup', 'mob-android-cleartext']],
  ['res/xml/network_security_config.xml', '<base-config cleartextTrafficPermitted="true" />', ['mob-android-cleartext']],
  ['AndroidManifest.xml', '<provider android:name=".Data"\n    android:authorities="x"\n    android:exported="true" />', ['mob-android-provider-exported']],
  ['AndroidManifest.xml', '<provider android:name=".Data" android:exported="true" android:readPermission="com.x.READ" />', [], ['mob-android-provider-exported']],
  ['AndroidManifest.xml', '<provider android:name=".Data" android:exported="false" />', [], ['mob-android-provider-exported']],
  ['Web.kt', 'webView.addJavascriptInterface(Bridge(), "Android")', ['mob-webview-js-bridge']],
  ['Web.java', 'settings.setAllowUniversalAccessFromFileURLs(true);', ['mob-webview-file-access']],
  ['Web.kt', 'settings.allowFileAccessFromFileURLs = true', ['mob-webview-file-access']],
  ['Prefs.java', 'getSharedPreferences("p", Context.MODE_WORLD_READABLE);', ['mob-world-readable']],
  ['Web.java', 'public void onReceivedSslError(WebView v, SslErrorHandler handler, SslError e) {\n  handler.proceed();\n}', ['mob-ssl-error-proceed']],
  ['Web.java', 'public void onReceivedSslError(WebView v, SslErrorHandler handler, SslError e) {\n  handler.cancel();\n}', [], ['mob-ssl-error-proceed']],
  ['Net.kt', 'override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {}', ['mob-trust-all-certs']],
  ['Net.java', 'HttpsURLConnection.setDefaultHostnameVerifier(SSLSocketFactory.ALLOW_ALL_HOSTNAME_VERIFIER);', ['mob-trust-all-certs']],
  ['lib/api.dart', 'client.badCertificateCallback = (cert, host, port) => true;', ['mob-trust-all-certs']],
  ['ios/Runner/Info.plist', '<key>NSAppTransportSecurity</key>\n<dict>\n  <key>NSAllowsArbitraryLoads</key>\n  <true/>\n</dict>', ['mob-ios-ats']],
  ['ios/Runner/Info.plist', '<key>NSAllowsArbitraryLoads</key>\n<false/>', [], ['mob-ios-ats']],
  ['Session.kt', 'prefs.edit().putString("auth_token", token).apply()', ['mob-insecure-storage']],
  ['Session.swift', 'UserDefaults.standard.set(password, forKey: "password")', ['mob-insecure-storage']],
  ['lib/auth.dart', "await prefs.setString('token', jwt);", ['mob-insecure-storage']],
  ['src/auth.js', "await AsyncStorage.setItem('accessToken', token);", ['mob-insecure-storage']],
  ['src/theme.js', "await AsyncStorage.setItem('theme', 'dark');", [], ['mob-insecure-storage']],
  ['Keychain.swift', 'kSecAttrAccessible: kSecAttrAccessibleAlways', ['mob-ios-keychain-always']],
  ['app/build.gradle', 'release {\n  minifyEnabled false\n}', ['mob-no-obfuscation']],
  ['app/build.gradle.kts', 'isMinifyEnabled = false', ['mob-no-obfuscation']],

  // APIs
  ['routes/users.js', 'const user = await User.create(req.body);', ['api-mass-assign-js']],
  ['routes/users.js', 'await user.update({ ...req.body });', ['api-mass-assign-js']],
  ['routes/users.js', 'const { name, email } = req.body; await User.create({ name, email });', [], ['api-mass-assign-js']],
  ['app/controllers/users_controller.rb', 'User.update(params.require(:user).permit!)', ['api-mass-assign-rails']],
  ['app/Models/User.php', 'protected $guarded = [];', ['api-mass-assign-php']],
  ['app/Http/UserController.php', 'User::create($request->all());', ['api-mass-assign-php']],
  ['api/serializers.py', 'class Meta:\n    model = User\n    fields = "__all__"', ['api-serializer-all-fields']],
  ['routes/items.js', 'Item.find().limit(parseInt(req.query.limit))', ['api-unbounded-limit']],
  ['routes/items.js', 'Item.find().limit(Math.min(parseInt(req.query.limit) || 20, 100))', [], ['api-unbounded-limit']],
  ['server.js', 'new ApolloServer({ typeDefs, resolvers, introspection: true })', ['api-graphql-introspection']],
  ['server.js', 'app.delete("/api/admin/users/:id", async (req, res) => { await User.destroy(req.params.id) })', ['api-admin-no-auth']],
  ['server.js', 'app.use("/api/admin", requireAdmin);\napp.delete("/api/admin/users/:id", async (req, res) => {})', [], ['api-admin-no-auth']],
  ['routes/orders.js', 'const order = await Order.findById(req.params.id); res.json(order);', ['api-bola-js']],
  ['routes/orders.js', 'const order = await Order.findOne({ _id: req.params.id, owner: req.user.id });', [], ['api-bola-js']],
  ['api/views.py', 'def get(self, request, pk):\n    order = Order.objects.get(pk=pk)', ['api-bola-py']],
  ['api/views.py', 'def get(self, request, pk):\n    order = Order.objects.get(pk=pk, owner=request.user)', [], ['api-bola-py']],

  ['.github/workflows/pr.yml', 'on: pull_request_target\njobs:\n  t:\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}', ['int-gha-prt']],
];

export async function run(log = console.log) {
  const engine = await loadEngine(new URL('../wasm/engine.wasm', import.meta.url));
  let pass = 0, fail = 0;
  const failures = [];
  const check = (name, ok, detail) => {
    if (ok) pass++; else { fail++; failures.push(`${name}: ${detail}`); }
  };

  check('motor', engine.kind === 'wasm', `se esperaba wasm, es ${engine.kind}`);

  for (const [path, code, expect, notExpect = []] of CASES) {
    const ids = new Set(scanFile(engine, path, code, { includeTests: false }).map((f) => f.rule));
    for (const id of expect) check(`${path} «${code.slice(0, 50)}»`, ids.has(id), `falta ${id} (saltaron: ${[...ids].join(', ') || 'ninguna'})`);
    for (const id of notExpect) check(`${path} «${code.slice(0, 50)}»`, !ids.has(id), `no debería saltar ${id}`);
  }

  // Todas las reglas de código tienen al menos un caso positivo
  const covered = new Set(CASES.flatMap((c) => c[2]));
  const uncovered = RULES.map((r) => r.id).filter((id) => !covered.has(id));
  log(`Reglas sin caso de prueba: ${uncovered.length} (${uncovered.join(', ')})`);

  // Secretos enmascarados en el fragmento
  const sf = scanFile(engine, 'a.js', 'const k = "AKIAIOSFODNN7ABCDEFG";', {});
  check('enmascarado', !sf[0].snippet[0].text.includes('AKIAIOSFODNN7ABCDEFG'), sf[0].snippet[0].text);

  // Números de línea correctos (WASM)
  const multi = 'línea 1 ñ\n// dos\nconst x = eval(a);\n';
  check('línea', scanFile(engine, 'b.js', multi, {}).find((f) => f.rule === 'inj-eval')?.line === 3, 'eval debería estar en la línea 3');

  // Archivos
  const pf = scanPaths(['.env', '.env.example', 'config/id_rsa', 'data/app.sqlite', 'node_modules/x/.env']).map((f) => `${f.rule}:${f.file}`);
  check('archivos', pf.includes('file-env:.env') && !pf.some((p) => p.includes('.env.example')) && pf.includes('file-key:config/id_rsa') && pf.includes('file-db:data/app.sqlite') && !pf.some((p) => p.includes('node_modules')), pf.join(', '));

  // Proyecto
  const repo = scanRepo(['package.json', 'Dockerfile', 'server.js'], new Map([
    ['package.json', '{"dependencies":{"express":"^4.0.0","evil":"*"}}'],
    ['Dockerfile', 'FROM node:22\nCMD node server.js'],
    ['server.js', 'const express = require("express"); app.post("/login", h)'],
  ])).map((f) => f.rule);
  for (const id of ['repo-no-security-md', 'repo-no-dep-updates', 'repo-no-lockfile', 'deps-wildcard', 'docker-root', 'repo-no-helmet', 'repo-no-rate-limit']) check('repo', repo.includes(id), `falta ${id}`);

  // Manifiestos
  const deps = parseManifests([
    { path: 'package-lock.json', text: JSON.stringify({ lockfileVersion: 3, packages: { '': {}, 'node_modules/lodash': { version: '4.17.15' }, 'node_modules/@babel/core': { version: '7.1.0' } } }) },
    { path: 'package.json', text: '{"dependencies":{"ignored":"1.0.0"}}' },
    { path: 'requirements.txt', text: 'Django==2.2.0\nflask>=1.0\nrequests[socks]==2.19.0' },
    { path: 'yarn.lock', text: '__metadata:\n  version: 6\n\n"minimist@^1.2.0", "minimist@^1.2.5":\n  version "1.2.5"\n' },
    { path: 'go.mod', text: 'module x\nrequire (\n  github.com/gin-gonic/gin v1.6.0\n)\n' },
    { path: 'Gemfile.lock', text: 'GEM\n  specs:\n    rails (5.2.0)\n      actionpack (= 5.2.0)\n\nPLATFORMS\n' },
  ]).map((d) => `${d.ecosystem}:${d.name}@${d.version}`);
  for (const d of ['npm:lodash@4.17.15', 'npm:@babel/core@7.1.0', 'PyPI:django@2.2.0', 'PyPI:requests@2.19.0', 'npm:minimist@1.2.5', 'Go:github.com/gin-gonic/gin@1.6.0', 'RubyGems:rails@5.2.0']) check('deps', deps.includes(d), `falta ${d} en ${deps.join(', ')}`);
  check('deps', !deps.some((d) => d.includes('ignored') || d.includes('__metadata') || d.includes('flask')), deps.join(', '));

  // Manifiestos de Java/Kotlin, .NET, Flutter y Swift
  {
    const pom = `<project><parent><groupId>org.springframework.boot</groupId><version>2.5.0</version></parent>
      <version>1.0.0</version>
      <properties><log4j.version>2.14.1</log4j.version></properties>
      <dependencies>
        <dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>\${log4j.version}</version></dependency>
        <dependency><groupId>com.fasterxml.jackson.core</groupId><artifactId>jackson-databind</artifactId><version>2.9.8</version></dependency>
        <dependency><groupId>org.example</groupId><artifactId>sin-version</artifactId></dependency>
      </dependencies>
      <build><plugins><plugin><groupId>org.apache.maven.plugins</groupId><artifactId>maven-compiler-plugin</artifactId><version>3.8.1</version></plugin></plugins></build></project>`;
    const gradle = `dependencies {
      implementation 'com.squareup.okhttp3:okhttp:3.12.0'
      implementation("com.google.code.gson:gson:2.8.5")
      implementation "org.jetbrains.kotlin:kotlin-stdlib:$kotlin_version"
      // implementation 'comentado:no:1.0.0'
    }
    android { buildTypes { release { minifyEnabled false } } }`;
    const toml = `[versions]\nretrofit = "2.5.0"\n[libraries]\nretrofit = { module = "com.squareup.retrofit2:retrofit", version.ref = "retrofit" }\nglide = "com.github.bumptech.glide:glide:4.9.0"\nroom = { group = "androidx.room", name = "room-runtime", version = "2.2.0" }\n`;
    const csproj = `<Project Sdk="Microsoft.NET.Sdk"><ItemGroup>
      <PackageReference Include="Newtonsoft.Json" Version="12.0.1" />
      <PackageReference Include="System.Text.Encodings.Web"><Version>4.5.0</Version></PackageReference>
      <PackageReference Update="NoCuenta" Version="1.0.0" />
    </ItemGroup></Project>`;
    const pubLock = `# Generated by pub\npackages:\n  dio:\n    dependency: "direct main"\n    description:\n      name: dio\n      url: "https://pub.dev"\n    source: hosted\n    version: "4.0.0"\n  http_parser:\n    dependency: transitive\n    description:\n      name: http_parser\n    source: hosted\n    version: "4.0.0"\n  flutter:\n    dependency: "direct main"\n    description: flutter\n    source: sdk\n    version: "0.0.0"\nsdks:\n  dart: ">=2.17.0 <3.0.0"\n`;
    const resolvedV2 = JSON.stringify({ pins: [{ identity: 'vapor', kind: 'remoteSourceControl', location: 'https://github.com/vapor/vapor.git', state: { revision: 'x', version: '4.0.0' } }, { identity: 'rama', location: 'https://github.com/a/b', state: { branch: 'main', revision: 'y' } }], version: 2 });
    const resolvedV1 = JSON.stringify({ object: { pins: [{ package: 'Alamofire', repositoryURL: 'https://github.com/Alamofire/Alamofire.git', state: { version: '4.9.0' } }] }, version: 1 });
    const got = parseManifests([
      { path: 'backend/pom.xml', text: pom },
      { path: 'app/build.gradle', text: gradle },
      { path: 'gradle/libs.versions.toml', text: toml },
      { path: 'mod/gradle.lockfile', text: '# comentario\ncom.google.guava:guava:30.0-jre=runtimeClasspath\nempty=\n' },
      { path: 'mod/build.gradle', text: "implementation 'ignorado:porque-hay-lockfile:1.0.0'" },
      { path: 'Api/Api.csproj', text: csproj },
      { path: 'Old/packages.config', text: '<packages><package id="jQuery" version="1.8.0" targetFramework="net45" /></packages>' },
      { path: 'Lock/packages.lock.json', text: JSON.stringify({ version: 1, dependencies: { 'net6.0': { 'Serilog': { type: 'Direct', requested: '[2.0.0, )', resolved: '2.0.0' }, 'Microsoft.CSharp': { type: 'Transitive', resolved: '4.0.1' }, 'MiProyecto': { type: 'Project' } } } }) },
      { path: 'Lock/Lock.csproj', text: '<PackageReference Include="Ignorado" Version="9.9.9" />' },
      { path: 'mobile/pubspec.lock', text: pubLock },
      { path: 'ios/Package.resolved', text: resolvedV2 },
      { path: 'old-ios/Package.resolved', text: resolvedV1 },
    ]);
    const ids = got.map((d) => `${d.ecosystem}:${d.name}@${d.version}`);
    for (const d of [
      'Maven:org.apache.logging.log4j:log4j-core@2.14.1', 'Maven:com.fasterxml.jackson.core:jackson-databind@2.9.8',
      'Maven:com.squareup.okhttp3:okhttp@3.12.0', 'Maven:com.google.code.gson:gson@2.8.5',
      'Maven:com.squareup.retrofit2:retrofit@2.5.0', 'Maven:com.github.bumptech.glide:glide@4.9.0', 'Maven:androidx.room:room-runtime@2.2.0',
      'Maven:com.google.guava:guava@30.0-jre',
      'NuGet:Newtonsoft.Json@12.0.1', 'NuGet:System.Text.Encodings.Web@4.5.0', 'NuGet:jQuery@1.8.0', 'NuGet:Serilog@2.0.0', 'NuGet:Microsoft.CSharp@4.0.1',
      'Pub:dio@4.0.0', 'Pub:http_parser@4.0.0',
      'SwiftURL:github.com/vapor/vapor@4.0.0', 'SwiftURL:github.com/Alamofire/Alamofire@4.9.0',
    ]) check('deps2', ids.includes(d), `falta ${d} en ${ids.join(', ')}`);
    for (const bad of ['maven-compiler-plugin', 'sin-version', 'kotlin-stdlib', 'comentado', 'porque-hay-lockfile', 'NoCuenta', 'Ignorado', 'MiProyecto', 'Pub:flutter', 'github.com/a/b', 'empty']) {
      check('deps2', !ids.some((d) => d.includes(bad)), `no debería aparecer ${bad}: ${ids.join(', ')}`);
    }
    const byName = (n) => got.find((d) => d.name === n);
    check('deps2', byName('dio').direct === true && byName('http_parser').direct === false && byName('Microsoft.CSharp').direct === false && byName('Serilog').direct === true && byName('com.google.guava:guava').direct === null, 'directa / indirecta');
    check('deps2', swiftName('git@github.com:apple/swift-nio.git') === 'github.com/apple/swift-nio' && swiftName('https://www.github.com/a/b/') === 'github.com/a/b', 'swiftName');
    for (const f of ['pom.xml', 'app/build.gradle', 'app/build.gradle.kts', 'gradle/libs.versions.toml', 'x/gradle.lockfile', 'Api/Api.csproj', 'packages.config', 'Directory.Packages.props', 'packages.lock.json', 'pubspec.lock', 'Package.resolved']) check('deps2', isManifest(f), `${f} debería ser manifiesto`);
    check('deps2', !isManifest('pubspec.yaml') && !isManifest('src/Main.java'), 'falsos manifiestos');
    // build.gradle sigue pasando por las reglas de código (p. ej. ofuscación desactivada)
    check('deps2', isScannableManifest('app/build.gradle') && !isScannableManifest('pubspec.lock') && !isScannableManifest('package-lock.json'), 'isScannableManifest');
    check('deps2', scanFile(engine, 'app/build.gradle', gradle, {}).some((f) => f.rule === 'mob-no-obfuscation'), 'mob-no-obfuscation en build.gradle');
  }

  // Entrada de URLs
  const p = (s) => JSON.stringify(parseRepoInput(s));
  check('url', p('https://github.com/OWASP/NodeGoat') === '{"owner":"OWASP","repo":"NodeGoat","ref":null}', p('https://github.com/OWASP/NodeGoat'));
  check('url', p('github.com/a/b.git') === '{"owner":"a","repo":"b","ref":null}', p('github.com/a/b.git'));
  check('url', p('https://github.com/a/b/tree/dev/src') === '{"owner":"a","repo":"b","ref":"dev/src"}', p('https://github.com/a/b/tree/dev/src'));
  check('url', p('git@github.com:a/b.git') === '{"owner":"a","repo":"b","ref":null}', p('git@github.com:a/b.git'));
  check('url', parseRepoInput('https://example.com') === null, 'example.com no es repo');
  check('url', JSON.stringify(parseTarget('https://demo.github.io/site/')) === '{"owner":"demo","repo":"site","ref":null}', 'GitHub Pages → repositorio');
  check('url', parseTarget('demo.github.io').repo === 'demo.github.io' && parseTarget('https://example.com') === null, 'GitHub Pages de usuario / web normal');
  const links = repoLinks('<a href="https://github.com/acme/shop">código</a> <a href="https://github.com/acme/shop.git">clonar</a> <a href="https://github.com/gohugoio/hugo">Hugo</a> <a href="https://github.com/sponsors/acme">x</a> <a href="https://gist.github.com/acme/abc">gist</a> github.com/features/actions');
  check('url', JSON.stringify(links.map((l) => `${l.owner}/${l.repo}:${l.links}`)) === '["acme/shop:2","gohugoio/hugo:1"]', `repositorios enlazados en una web: ${JSON.stringify(links)}`);
  check('url', repoLinks('Ver github.com/acme/shop.').length === 1 && repoLinks('Ver github.com/acme/shop.')[0].repo === 'shop' && repoLinks(null).length === 0, 'punto final y página vacía');

  // Clasificación en las tres listas
  const cl = (f) => JSON.stringify(classify(f));
  check('classify', cl({ rule: 'ac-ssrf', cat: 'A01' }) === '{"web":"A01","api":"API7","mobile":"M4"}', cl({ rule: 'ac-ssrf', cat: 'A01' }));
  check('classify', cl({ rule: 'secret-aws', cat: 'A07' }) === '{"web":"A07","api":"API2","mobile":"M1"}', cl({ rule: 'secret-aws', cat: 'A07' }));
  check('classify', cl({ rule: 'inj-eval', cat: 'A05' }) === '{"web":"A05","api":"OTRO","mobile":"M4"}', cl({ rule: 'inj-eval', cat: 'A05' }));
  const mob = scanFile(engine, 'AndroidManifest.xml', '<application android:usesCleartextTraffic="true">', {})[0];
  check('classify', classify(mob).mobile === 'M5' && classify(mob).web === 'A04', cl(mob));
  // Toda regla (de código, archivo o proyecto) cae en una categoría que existe en cada lista
  const repoRules = scanRepo(['package.json', 'Dockerfile', 'server.js', 'schema.js'], new Map([
    ['package.json', '{"dependencies":{"express":"^4.0.0","evil":"*"}}'],
    ['Dockerfile', 'FROM node:22'],
    ['server.js', 'const express = require("express"); app.post("/login", h)'],
    ['schema.js', 'import { ApolloServer } from "@apollo/server";'],
  ]));
  check('repo', repoRules.some((f) => f.rule === 'api-graphql-no-limits'), 'falta api-graphql-no-limits');
  const everyRule = [...RULES.map((r) => ({ rule: r.id, cat: r.cat, api: r.api, mobile: r.mobile })), ...repoRules, { rule: 'dep-vulnerable', cat: 'A03' }];
  for (const f of everyRule) {
    const c = classify(f);
    for (const k of ['web', 'api', 'mobile']) check('classify', !!STANDARDS[k].cats[c[k]], `${f.rule}: ${k}=${c[k]} no existe`);
  }
  const sm = summarize([{ rule: 'ac-ssrf', cat: 'A01', sev: 'high', conf: 'high' }]);
  check('summary', sm.byStd.api.API7?.high === 1 && sm.byStd.mobile.M4?.high === 1 && sm.byCat.A01?.high === 1, JSON.stringify(sm.byStd));

  // Tipo de proyecto
  const prof = (paths, texts = {}) => detectProfile(paths, new Map(Object.entries(texts))).std;
  check('perfil', prof(['app/src/main/AndroidManifest.xml', 'app/build.gradle']) === 'mobile', 'Android → mobile');
  check('perfil', prof(['pubspec.yaml', 'lib/main.dart']) === 'mobile', 'Flutter → mobile');
  check('perfil', prof(['package.json', 'App.js'], { 'package.json': '{"dependencies":{"react-native":"0.74.0"}}' }) === 'mobile', 'React Native → mobile');
  check('perfil', prof(['main.py'], { 'main.py': 'from fastapi import FastAPI' }) === 'api', 'FastAPI → api');
  check('perfil', prof(['server.js', 'routes/users.js'], { 'server.js': 'const express = require("express")' }) === 'api', 'Express sin vistas → api');
  check('perfil', prof(['server.js', 'views/index.ejs'], { 'server.js': 'const express = require("express")' }) === 'web', 'Express con vistas → web');
  check('perfil', prof(['index.html', 'js/app.js']) === 'web', 'web estática → web');
  const kinds = (paths, texts = {}) => detectProfile(paths, new Map(Object.entries(texts))).types.join('+');
  check('perfil', kinds(['server.js', 'views/index.ejs'], { 'server.js': 'const express = require("express")' }) === 'web+api', 'Express con vistas → web+api');
  check('perfil', kinds(['ios/App.xcodeproj/project.pbxproj', 'App.tsx', 'api/openapi.yaml']) === 'api+mobile', 'app móvil con su API → api+mobile (sin web por los .tsx)');
  check('perfil', kinds(['index.html', 'docs/api.html', 'README.md']) === 'web', 'web estática → web');
  check('perfil', kinds(['main.py', 'docs/index.html']) === 'web', 'el HTML de docs/ no cuenta: sin señales → web por defecto');
  check('perfil', kinds(['README.md', 'lib/index.js']) === 'web', 'sin señales → web');
  // Solo rutas y manifiestos (lo que se lee antes de analizar)
  check('perfil', kinds(['package.json', 'src/index.ts'], { 'package.json': '{"dependencies":{"fastify":"^4.0.0"}}' }) === 'api', 'fastify en package.json → api');
  check('perfil', kinds(['requirements.txt', 'app/main.py'], { 'requirements.txt': 'uvicorn\nFastAPI==0.110\n' }) === 'api', 'FastAPI en requirements.txt → api');
  check('perfil', kinds(['pyproject.toml'], { 'pyproject.toml': 'dependencies = ["flask>=3"]' }) === 'api', 'flask en pyproject → api');
  check('perfil', kinds(['requirements.txt'], { 'requirements.txt': '# built with flask.\nrequests' }) === 'web', 'mencionar flask en un comentario no cuenta');
  check('perfil', kinds(['go.mod', 'main.go'], { 'go.mod': 'require github.com/gin-gonic/gin v1.9.1' }) === 'api', 'gin en go.mod → api');
  check('perfil', kinds(['package.json', 'src/App.vue'], { 'package.json': '{"dependencies":{"vue":"^3","express":"^4"}}' }) === 'web+api', 'Vue + Express → web+api');
  // Archivos grandes: solo cuenta como hueco el código propio
  {
    const big = (path) => isLargeCode({ path, size: 500_000 }, isManifest);
    check('grandes', big('src/generated/api.ts') && big('frontend/three.js'), 'código grande debería contar');
    check('grandes', !big('img/foto.png') && !big('node_modules/x/index.js') && !big('dist/app.min.js') && !isLargeCode({ path: 'src/a.js', size: 1000 }, isManifest), 'imágenes, librerías, minificados o archivos pequeños no cuentan');
  }
  const df = detectionFiles(['package.json', 'node_modules/x/package.json', 'apps/api/package.json', 'a/b/c/package.json', 'examples/demo/requirements.txt', 'go.mod', 'src/a.js']);
  check('perfil', df.join() === 'package.json,go.mod,apps/api/package.json', `manifiestos para detectar: ${df}`);

  // Falsos positivos: dónde está el código y qué es código
  {
    const ids = (path, code) => scanFile(engine, path, code).map((f) => f.rule);
    check('fp-ruta', pathKind('tests/a.py') === 'test' && pathKind('examples/auth/index.js') === 'example' && pathKind('docs/conf.py') === 'docs' && pathKind('src/app.js') === null, 'pathKind');
    check('fp-contexto', !ids('a.py', 'def f():\n    """Ejemplo:\n\n    DEBUG = True\n    """\n').includes('cfg-debug-true'), 'DEBUG = True dentro de una docstring no cuenta');
    check('fp-contexto', ids('settings.py', 'DEBUG = True\n').includes('cfg-debug-true'), 'DEBUG = True en el código sí cuenta');
    check('fp-contexto', !ids('a.js', "const s = 'javascript:eval(document.cookie)';").includes('inj-eval'), 'eval( dentro de una cadena no cuenta');
    check('fp-contexto', !ids('a.js', 'run(); // luego eval(x)').includes('inj-eval') && !ids('a.js', '/*\n eval(x)\n*/').includes('inj-eval'), 'eval( en comentarios no cuenta');
    check('fp-contexto', ids('a.js', 'const t = `${eval(code)}`;').includes('inj-eval'), 'eval( dentro de ${…} en una plantilla sí es código');
    check('fp-contexto', ids('a.ts', 'export const randomPassword = () => `${Math.random().toString(36)}`').includes('crypto-weak-random'), 'Math.random() dentro de ${…} sí es código');
    check('fp-contexto', !ids('a.py', 'q = """ eval(x) """').includes('inj-eval') && ids('a.py', 'q = eval(x)').includes('inj-eval'), 'eval en cadena triple de Python no cuenta; en código sí');
    check('fp-contexto', ids('a.php', 'ini_set("display_errors", "1");').includes('cfg-php-errors'), 'las reglas inString siguen buscando dentro de cadenas');
    check('fp-contexto', ids('a.js', 'const u = "http://api.tienda.com/v1";').includes('crypto-http'), 'crypto-http sigue viendo URLs en cadenas');
    check('fp-contexto', ids('a.js', '// clave: "AKIAIOSFODNN7ABCDEFG"').includes('secret-aws'), 'un secreto en un comentario sigue siendo un secreto');

    // Secretos: valores de relleno y referencias
    check('fp-secretos', !ids('t.py', 'login({"password": "incorrect"})').includes('secret-hardcoded') && !ids('c.py', 'SECRET_KEY = "config"').includes('secret-hardcoded') && !ids('a.js', "hash({ password: 'foobar' })").includes('secret-hardcoded'), 'valores de relleno');
    check('fp-secretos', ids('c.py', 'password = "admin123"').includes('secret-hardcoded'), 'una contraseña débil real sí cuenta');
    check('fp-secretos', !ids('.github/workflows/d.yml', 'env:\n  FASTAPI_CLOUD_TOKEN: ${{ secrets.FASTAPI_CLOUD_TOKEN }}\n').includes('secret-entropy'), '${{ secrets.X }} es una referencia');
    check('fp-secretos', !ids('login.py', 'access_token_expires = timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)').includes('secret-entropy'), 'settings.X es una referencia');

    // Archivos por nombre: .npmrc y .env según su contenido
    const byName = (p, text) => scanPaths([p], text === undefined ? new Map() : new Map([[p, text]])).map((f) => f.rule);
    check('fp-archivos', !byName('.npmrc', 'package-lock=false\nignore-scripts=true\n').includes('file-credentials'), '.npmrc sin credenciales');
    check('fp-archivos', byName('.npmrc', '//registry.npmjs.org/:_authToken=npm_abc123\n').includes('file-credentials') && byName('.npmrc').includes('file-credentials'), '.npmrc con token (o sin leer) sí cuenta');
    const envSev = (text) => scanPaths(['.env'], new Map([['.env', text]]))[0]?.sev;
    check('fp-archivos', envSev('SECRET_KEY=changethis\nPOSTGRES_PASSWORD=changethis\nSMTP_PASSWORD=\nDOMAIN=localhost\n') === 'low', `.env con valores de ejemplo: ${envSev('SECRET_KEY=changethis')}`);
    check('fp-archivos', envSev('SECRET_KEY=8f2kA9qZx7Lm3Pw\n') === 'high', '.env con un secreto real');

    // Comprobaciones de proyecto: solo el código del proyecto, sin comentarios; librerías sin lockfile
    const repo = (files) => scanRepo(Object.keys(files), new Map(Object.entries(files))).map((f) => f.rule);
    check('fp-proyecto', !repo({ 'lib/app.js': '/**\n * , express = require("express")\n */', 'examples/a.js': 'const express = require("express")', '.gitignore': '' }).includes('repo-no-helmet'), 'Express solo en comentarios o ejemplos');
    check('fp-proyecto', repo({ 'server.js': 'const express = require("express")', '.gitignore': '' }).includes('repo-no-helmet'), 'Express en el código del proyecto');
    const lib = JSON.stringify({ name: 'milib', main: 'index.js', files: ['lib/'], dependencies: { qs: '^6.0.0' } });
    const app = JSON.stringify({ name: 'miapp', private: true, scripts: { start: 'node .' }, dependencies: { qs: '^6.0.0' } });
    check('fp-proyecto', !repo({ 'package.json': lib }).includes('repo-no-lockfile') && repo({ 'package.json': app }).includes('repo-no-lockfile'), 'lockfile: librería no, aplicación sí');
    check('fp-proyecto', !repo({ 'package.json': app, 'bun.lock': '', 'frontend/package.json': app }).includes('repo-no-lockfile'), 'monorepo con bun.lock');

    // Librerías: rango que ya admite la versión arreglada
    check('fp-deps', rangeAllows({ version: '6.16.0', range: '^' }, '6.16.1') && !rangeAllows({ version: '6.16.0', range: '^' }, '7.0.0') && rangeAllows({ version: '1.2.3', range: '~' }, '1.2.9') && !rangeAllows({ version: '1.2.3', range: '~' }, '1.3.0') && !rangeAllows({ version: '0.4.1', range: '^' }, '0.5.0') && !rangeAllows({ version: '6.16.0' }, '6.16.1'), 'rangeAllows');
    const vuln = (fixed) => ({ id: 'X', severity: 'medium', fixed, aliases: [], summary: 's', url: 'https://osv.dev' });
    const [inRange] = depFindings([{ dep: { ecosystem: 'npm', name: 'qs', version: '6.16.0', range: '^', source: 'package.json' }, vulns: [vuln('6.16.1')] }]);
    check('fp-deps', inRange.sev === 'low' && inRange.title.includes('^6.16.0') && inRange.fix[0].includes('^6.16.1'), JSON.stringify([inRange.sev, inRange.title, inRange.fix[0]]));
    const [outRange] = depFindings([{ dep: { ecosystem: 'npm', name: 'qs', version: '6.16.0', range: '^', source: 'package.json' }, vulns: [vuln('7.0.0')] }]);
    check('fp-deps', outRange.sev === 'medium', 'si el arreglo no entra en el rango, se mantiene la gravedad');
    const parsed = parseManifests([{ path: 'package.json', text: '{"dependencies":{"qs":"^6.16.0","lodash":"4.17.20"}}' }]);
    check('fp-deps', parsed.find((d) => d.name === 'qs')?.range === '^' && !parsed.find((d) => d.name === 'lodash')?.range, JSON.stringify(parsed));
  }

  // Hallazgos ignorados: comentarios en el código
  {
    const code = [
      'eval(a) // reposhield-ignore inj-eval -- datos internos',
      'eval(b) // reposhield-ignore otra-regla',
      '// reposhield-ignore-next-line',
      'eval(c)',
      'eval(d) # reposhield-ignore porque sí',
    ].join('\n');
    const fs = scanFile(engine, 'src/a.js', code, {}).filter((f) => f.rule === 'inj-eval');
    const { active, suppressed } = applySuppressions(fs, new Map([['src/a.js', code]]));
    check('ignorar', active.map((f) => f.line).join() === '2', `activos en líneas ${active.map((f) => f.line)}`);
    check('ignorar', suppressed.map((f) => f.line).join() === '1,4,5', `ignorados en líneas ${suppressed.map((f) => f.line)}`);
    check('ignorar', suppressed[0].suppressed.reason === 'datos internos' && suppressed[2].suppressed.reason === 'porque sí', JSON.stringify(suppressed.map((f) => f.suppressed)));
    const html = '<script src="http://x.com/a.js"></script> <!-- reposhield-ignore -->';
    const h = applySuppressions([{ rule: 'any-rule', file: 'i.html', line: 1 }], new Map([['i.html', html]]));
    check('ignorar', h.suppressed.length === 1 && h.suppressed[0].suppressed.reason === '', 'comentario HTML sin reglas ignora todo');
  }

  // Hallazgos ignorados: .reposhield.json
  {
    const cfg = parseConfig('{"ignore":[{"rule":"inj-eval","path":"scripts/**"},{"path":"docs/"},{"package":"lodash","reason":"migrando"},{"rule":["repo-no-security-md"]},{}]}');
    check('config', cfg.rules.length === 4 && /entradas 5/.test(cfg.error || ''), JSON.stringify(cfg));
    check('config', !!parseConfig('{nope').error && parseConfig(null).error === null, 'JSON inválido');
    const fs = [
      { rule: 'inj-eval', file: 'scripts/x/y.js', line: 3 }, { rule: 'inj-eval', file: 'src/y.js', line: 3 },
      { rule: 'web-x', file: 'docs/a/b.md' }, { rule: 'dep-vulnerable', file: 'package-lock.json', package: { name: 'lodash' } },
      { rule: 'dep-vulnerable', file: 'package-lock.json', package: { name: 'express' } },
      { rule: 'repo-no-security-md', file: null }, { rule: 'repo-no-gitignore', file: null },
    ];
    const r = applySuppressions(fs, new Map(), cfg);
    check('config', r.active.map((f) => f.file || f.rule).join() === 'src/y.js,package-lock.json,repo-no-gitignore', r.active.map((f) => f.file || f.rule).join());
    check('config', r.suppressed.find((f) => f.package?.name === 'lodash')?.suppressed.reason === 'migrando', 'motivo del paquete');
    const g = (glob, path) => globToRe(glob).test(path);
    check('glob', g('*.test.js', 'a.test.js') && !g('*.test.js', 'src/a.test.js') && g('**/*.test.js', 'src/a/b.test.js') && g('**/*.test.js', 'b.test.js'), '* y **');
    check('glob', g('src', 'src/a.js') && g('./src/', 'src/a/b.js') && !g('src', 'srcx/a.js') && g('a?.js', 'ab.js'), 'carpetas y ?');
  }

  // Tipo de proyecto: cada tipo solo recibe sus reglas específicas + las comunes
  {
    const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
    check('tipo', same(scopeOf('mob-android-cleartext'), ['mobile']) && same(scopeOf('api-bola-js'), ['api']) && same(scopeOf('xss-innerhtml'), ['web']), 'reglas específicas');
    check('tipo', same(scopeOf('secret-aws'), ['web', 'api', 'mobile']) && same(scopeOf('dep-vulnerable'), ['web', 'api', 'mobile']), 'reglas comunes');
    // Toda regla del catálogo aplica al menos a un tipo
    check('tipo', RULES.every((r) => scopeOf(r.id).length > 0), 'reglas sin tipo');
    const fs = [{ rule: 'mob-ios-ats' }, { rule: 'api-mass-assign-js' }, { rule: 'xss-react' }, { rule: 'inj-eval' }];
    const ids = (types) => filterByTypes(fs, types).map((f) => f.rule).join();
    check('tipo', ids(['web']) === 'xss-react,inj-eval', `web: ${ids(['web'])}`);
    check('tipo', ids(['api']) === 'api-mass-assign-js,inj-eval', `api: ${ids(['api'])}`);
    check('tipo', ids(['mobile']) === 'mob-ios-ats,inj-eval', `móvil: ${ids(['mobile'])}`);
    check('tipo', ids(['web', 'api', 'mobile']) === 'mob-ios-ats,api-mass-assign-js,xss-react,inj-eval', 'todo');
    // Una web con un AndroidManifest suelto no debe dar hallazgos de móvil
    const android = scanFile(engine, 'AndroidManifest.xml', '<application android:usesCleartextTraffic="true" android:debuggable="true">', {});
    check('tipo', android.length > 0 && filterByTypes(android, ['web']).length === 0, 'web sin hallazgos móviles');
    check('tipo', same(parseTypes('web,api'), ['web', 'api']) && same(parseTypes('todo'), ['web', 'api', 'mobile']) && same(parseTypes('Móvil'), ['mobile']) && same(parseTypes(['api']), ['api']), 'parseTypes');
    check('tipo', parseTypes('') === null && parseTypes('nada') === null, 'parseTypes vacío');
  }

  // Explicaciones ampliadas: todas las reglas tienen ataque, impacto, ejemplo y referencias
  {
    // Reglas definidas en el código (proyecto, web publicada, entropía, librerías): se leen del fuente
    const src = (await Promise.all(['../js/scanner.js', '../js/worker.js'].map((u) => fetch(new URL(u, import.meta.url)).then((r) => r.text())))).join('\n');
    const codeIds = [...src.matchAll(/rule: '([a-z][\w-]+)'/g)].map((m) => m[1]);
    const all = [...new Set([...RULES.map((r) => r.id), ...FILE_RULES.map((r) => r.id), ...codeIds])];
    check('explicación', all.length > 120, `solo ${all.length} reglas encontradas`);
    for (const id of all) {
      const e = EXPLAIN[id];
      if (!e) { check('explicación', false, `${id} no tiene explicación`); continue; }
      const st = STORY[id];
      check('explicación', typeof st?.attack === 'string' && st.attack.length > 150, `${id}: falta la historia del ataque`);
      check('explicación', typeof st?.impact === 'string' && st.impact.length > 40, `${id}: falta el impacto`);
      // Versión sencilla: lo primero que se lee del ataque, para quien no programa. Corta, sin código ni jerga
      // Qué es: el término del título explicado en una frase, antes de lo encontrado
      const df = DEFINE[id];
      check('qué es', typeof df === 'string' && df.length > 50 && df.length <= 240 && /^[A-ZÁÉÍÓÚÑ]/.test(df) && df.endsWith('.'), `${id}: falta la definición o no es una frase completa`);
      const pl = PLAIN[id];
      check('sencillo', typeof pl === 'string' && pl.length > 60 && pl.length <= 340, `${id}: falta la versión sencilla del ataque o es demasiado larga`);
      if (typeof pl === 'string') {
        check('sencillo', /^[A-ZÁÉÍÓÚÑ¿]/.test(pl) && /[.!?]$/.test(pl), `${id}: la versión sencilla no es una frase completa`);
        const jerga = pl.match(/[`{}<>$=|\\/()_]|\b(?:[A-Z]{3,}|[a-z]+\.[a-z]{2,}|exploit|payload|script|shell|bypass)\b/);
        check('sencillo', !jerga, `${id}: la versión sencilla tiene código o jerga: ${jerga?.[0]}`);
      }
      // Lenguaje natural: frases completas; el código, solo en fragmentos cortos entre «» (el completo va en el ejemplo)
      for (const t of [st?.attack || '', st?.impact || '']) {
        check('explicación', /^[A-ZÁÉÍÓÚÑ¿«]/.test(t) && /[.!?»]$/.test(t), `${id}: el texto no empieza o no acaba como una frase`);
        const quotes = [...t.matchAll(/«([^»]*)»/g)].map((m) => m[1]);
        check('explicación', quotes.every((q) => q.length <= 60), `${id}: fragmento entre «» demasiado largo: ${quotes.find((q) => q.length > 60)}`);
        const prose = t.replace(/«[^»]*»/g, '«…»');
        // El punto y coma se permite: fuera de «» es puntuación
        check('explicación', !/[`{}<>$=|\\]|\/etc\/|\.\.\/|  /.test(prose), `${id}: código fuera de «»: ${prose.match(/[`{}<>$=|\\]|\/etc\/|\.\.\/|  /)?.[0]}`);
      }
      check('explicación', e.code?.length >= 1 && e.code.every((c) => c.lang && c.bad.trim() && c.good.trim() && c.bad !== c.good), `${id}: ejemplo de código incompleto`);
      check('explicación', e.code?.every((c) => !/^\s/.test(c.bad) && !/^\s/.test(c.good)), `${id}: el ejemplo conserva sangría`);
      check('explicación', e.refs?.length >= 1 && e.refs.every((r) => r.label && /^https:\/\//.test(r.url)), `${id}: faltan referencias`);
    }
    // Ninguna explicación de una regla que no existe (erratas en los ids)
    for (const id of Object.keys(EXPLAIN)) check('explicación', all.includes(id), `explicación de una regla inexistente: ${id}`);
    for (const id of Object.keys(STORY)) check('explicación', all.includes(id), `historia de una regla inexistente: ${id}`);
    for (const id of Object.keys(DEFINE)) check('qué es', all.includes(id), `definición de una regla inexistente: ${id}`);

    // Inglés: cada regla tiene su título, explicación y pasos; cada historia, versión sencilla, definición
    // y comprobación, su traducción; y nada de eso conserva texto en español
    const ES = /[¿¡áéíóúñÁÉÍÓÚÑ]|\b(?:el|los|las|del|que|para|con|una|desde)\b/;
    const esIn = (x) => ES.exec(JSON.stringify(x))?.[0];
    for (const r of [...RULES, ...FILE_RULES]) {
      const e = RULES_EN[r.id];
      check('inglés', e && e.title && e.what && e.fix?.length === r.fix.length, `${r.id}: falta el texto en inglés o no tiene los mismos pasos`);
      if (e) check('inglés', !esIn(e), `${r.id}: texto en inglés con «${esIn(e)}»`);
    }
    for (const id of Object.keys(RULES_EN)) check('inglés', all.includes(id), `texto en inglés de una regla inexistente: ${id}`);
    for (const id of Object.keys(STORY)) {
      check('inglés', STORY_EN[id]?.attack && STORY_EN[id]?.impact, `${id}: falta la historia en inglés`);
      if (STORY_EN[id]) check('inglés', !esIn(STORY_EN[id]), `${id}: historia en inglés con «${esIn(STORY_EN[id])}»`);
    }
    // PLAIN y DEFINE en inglés van por el primer id de cada grupo: basta con que cada id resuelva a un texto
    for (const [name, es, tr] of [['sencillo', PLAIN, PLAIN_EN], ['qué es', DEFINE, DEFINE_EN]]) {
      const firstOf = Object.fromEntries(Object.entries(tr).map(([id, text]) => [id, text]));
      for (const id of Object.keys(es)) {
        const group = Object.keys(es).filter((k) => es[k] === es[id]);
        check('inglés', group.some((k) => firstOf[k]), `${id}: falta «${name}» en inglés`);
      }
      for (const [id, text] of Object.entries(tr)) check('inglés', es[id] && !esIn(text), `${name} en inglés de ${id}: no existe o tiene «${esIn(text)}»`);
    }
    check('inglés', JSON.stringify(Object.keys(CHECK_EN).sort()) === JSON.stringify(Object.keys(CHECK).sort()), 'las comprobaciones en inglés no cubren las mismas reglas');
    for (const [id, text] of Object.entries(CHECK_EN)) check('inglés', !esIn(text), `comprobación en inglés de ${id} con «${esIn(text)}»`);
    const cwes = new Set(Object.values(EXPLAIN).flatMap((e) => e.refs || []).map((r) => r.label.match(/^CWE-(\d+)/)?.[1]).filter(Boolean));
    for (const n of cwes) check('inglés', CWE_EN[n], `CWE-${n} sin nombre en inglés`);
    for (const list of Object.values(STANDARDS)) for (const [k, c] of Object.entries(list.cats)) if (k !== 'OTRO') check('inglés', CATS_EN[k]?.tips?.length === c.tips.length, `${k}: falta la categoría OWASP en inglés`);
    // Los ejemplos de código, ya con sus comentarios en inglés, no conservan tildes ni eñes
    for (const [id, e] of Object.entries(EXPLAIN)) for (const c of e.code || []) {
      const text = CODE_EN.reduce((acc, [es, tr]) => acc.split(es).join(tr), `${c.bad}\n${c.good}`);
      const m = /[¿¡áéíóúñ]/.exec(text);
      check('inglés', !m, `${id} (${c.lang}): ejemplo con texto en español: ${m && text.slice(Math.max(0, m.index - 40), m.index + 20)}`);
    }
    // Los hallazgos se generan en el idioma del análisis
    setLang('en');
    const enF = scanFile(engine, 'src/a.js', 'eval(req.query.code)\n', {});
    setLang('es');
    check('inglés', enF[0]?.title === RULES_EN['inj-eval'].title && uiLang === 'es', `hallazgo en inglés: ${enF[0]?.title}`);
    check('qué es', whatOf({ rule: 'inj-eval', what: 'X.' }) === `${DEFINE['inj-eval']} X.` && whatOf({ rule: 'nada', what: 'X.' }) === 'X.' && termFor({ rule: 'inj-sql-concat' }) === 'CWE-89', 'whatOf y termFor');
    for (const id of Object.keys(PLAIN)) check('sencillo', all.includes(id), `versión sencilla de una regla inexistente: ${id}`);
    // Se elige el ejemplo del lenguaje del archivo afectado
    const lang = (rule, file) => explainFor({ rule, file })?.code?.lang;
    check('explicación', lang('inj-sql-concat', 'src/Repo.java') === 'java' && lang('inj-sql-concat', 'db/q.py') === 'py' && lang('inj-sql-concat', 'x.go') === 'go', 'lenguaje del ejemplo');
    check('explicación', lang('inj-sql-concat', 'raro.xyz') === 'java' && lang('inj-sql-concat', null) === 'java', 'ejemplo por defecto');
    check('explicación', lang('mob-insecure-storage', 'lib/auth.dart') === 'dart' && lang('mob-insecure-storage', 'App.tsx') === 'js', 'ejemplo móvil');
    check('explicación', explainFor({ rule: 'regla-inventada' }) === null, 'regla sin explicación');
    // Detecciones orientativas: cada una dice cómo comprobar si el aviso es real
    const lowIds = new Set([...RULES, ...FILE_RULES].filter((r) => r.conf === 'low').map((r) => r.id));
    for (const m of src.matchAll(/rule: '([a-z][\w-]+)'[^\n]*conf: 'low'/g)) lowIds.add(m[1]);
    check('comprobar', lowIds.size >= 20, `solo ${lowIds.size} reglas de confianza baja encontradas`);
    for (const id of lowIds) check('comprobar', typeof CHECK[id] === 'string' && CHECK[id].length > 60 && /[.!?»]$/.test(CHECK[id]), `${id}: falta «Cómo comprobarlo»`);
    for (const id of Object.keys(CHECK)) check('comprobar', lowIds.has(id), `«Cómo comprobarlo» de una regla que no es orientativa o no existe: ${id}`);
    const ev = explainFor({ rule: 'inj-eval', file: 'a.js' });
    check('explicación', ev.plain === PLAIN['inj-eval'] && ev.attack === STORY['inj-eval'].attack && ev.impact === STORY['inj-eval'].impact && ev.code.lang === 'js' && ev.refs.length > 0, 'explainFor devuelve historia, ejemplo y referencias');
  }

  // «¿Qué hemos encontrado?» y «Cómo solucionarlo» en lenguaje natural, en todas las reglas
  {
    // El punto y coma se permite: aquí es puntuación (los fragmentos de código ya los delatan = { < $)
    const CODE_BITS = /[`{}<>$=|\\]|\.\.\/|  /;
    const prose = (where, t) => {
      check('textos', /^[A-ZÁÉÍÓÚÑ¿«]/.test(t) && /[.!?»]$/.test(t), `${where}: no es una frase completa: «${t.slice(0, 60)}…»`);
      check('textos', !CODE_BITS.test(t), `${where}: incluye código o símbolos técnicos («${t.match(CODE_BITS)?.[0]}»): ${t.slice(0, 80)}`);
    };
    const texts = (f, where) => { prose(`${where} (qué)`, f.what); f.fix.forEach((x, i) => prose(`${where} (paso ${i + 1})`, x)); check('textos', f.fix.length >= 1, `${where}: sin pasos`); };
    for (const r of [...RULES, ...FILE_RULES]) texts(r, r.id);
    // Reglas de proyecto, generadas al vuelo con datos del repositorio
    const generated = scanRepo(['package.json', 'requirements.txt', 'Dockerfile', 'server.js', 'schema.js'], new Map([
      ['package.json', '{"dependencies":{"express":"^4.0.0","evil":"*","fork":"github:alguien/fork"}}'],
      ['requirements.txt', 'flask>=1.0\nrequests\ndjango==4.2.0'],
      ['Dockerfile', 'FROM node:22'],
      ['server.js', 'const express = require("express"); app.post("/login", h)'],
      ['schema.js', 'import { ApolloServer } from "@apollo/server";'],
    ]));
    check('textos', generated.length >= 8, `solo ${generated.length} reglas de proyecto generadas`);
    for (const f of generated) texts(f, f.rule);
    const env = scanFile(engine, '.env', 'API_SECRET=q8Zt4vLr9Xw2Ny7Kp3Hs6Bd1Fj5Gm0Tc', {}).find((f) => f.rule === 'secret-entropy');
    texts(env, 'secret-entropy');
    // Librerías vulnerables de cada ecosistema, con y sin versión corregida
    for (const ecosystem of ['npm', 'PyPI', 'Maven', 'NuGet', 'Pub', 'SwiftURL', 'Go', 'crates.io']) {
      for (const fixed of ['2.0.0', null]) {
        const [d] = depFindings([{ dep: { ecosystem, name: 'lib', version: '1.0.0', source: 'x' }, vulns: [{ id: 'X', severity: 'high', fixed, aliases: [], summary: 's', url: 'https://osv.dev' }] }]);
        texts(d, `dep-vulnerable ${ecosystem}${fixed ? '' : ' sin corrección'}`);
      }
    }
  }

  // Puntuación
  const s0 = summarize([]);
  check('score', s0.score === 100 && s0.verdict === 'pass', JSON.stringify(s0));
  const s1 = summarize([{ rule: 'x', cat: 'A05', sev: 'critical', conf: 'high' }]);
  check('score', s1.score <= 49 && s1.verdict === 'fail', JSON.stringify(s1));

  log(`\n${pass} correctas, ${fail} fallidas`);
  failures.forEach((f) => log('✗ ' + f));
  return { pass, fail, failures };
}

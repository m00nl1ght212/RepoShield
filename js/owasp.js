// Listas OWASP explicadas en lenguaje claro: Top 10 Web (2025), API Security Top 10 (2023)
// y Mobile Top 10 (2024). Cada hallazgo se clasifica en las tres (ver classify).
import { lang } from './i18n.js';
import { CATS_EN, OTHER_EN, SEVERITY_EN } from './en/owasp.js';

export const OWASP = {
  A01: {
    name: 'Control de acceso roto',
    official: 'A01:2025 – Broken Access Control',
    icon: 'i-lock',
    plain: 'Alguien puede ver o hacer cosas que no debería: leer datos de otros usuarios, entrar en zonas de administración o tocar archivos del servidor.',
    define: 'El control de acceso roto se produce cuando la aplicación no comprueba si un usuario tiene permiso para lo que solicita, lo que permite leer datos de otros usuarios, entrar en zonas de administración o acceder a archivos del servidor.',
    tips: [
      'Denegar el acceso por defecto y conceder solo lo necesario.',
      'Comprobar en el servidor (nunca solo en el navegador) que el usuario tiene permiso para cada acción.',
      'No construir rutas de archivos ni URLs con datos que envía el usuario.',
    ],
  },
  A02: {
    name: 'Configuración de seguridad incorrecta',
    official: 'A02:2025 – Security Misconfiguration',
    icon: 'i-gear',
    plain: 'La aplicación funciona, pero con ajustes peligrosos: modo depuración activo, permisos demasiado abiertos o archivos sensibles publicados.',
    define: 'La configuración de seguridad incorrecta se produce cuando la aplicación se despliega con ajustes peligrosos: modo de depuración activo, permisos demasiado abiertos o archivos sensibles publicados.',
    tips: [
      'Usar configuraciones distintas para desarrollo y producción.',
      'Desactivar la depuración y los mensajes de error detallados en producción.',
      'No subir al repositorio archivos .env, copias de bases de datos ni claves.',
    ],
  },
  A03: {
    name: 'Fallos en la cadena de suministro',
    official: 'A03:2025 – Software Supply Chain Failures',
    icon: 'i-package',
    plain: 'El proyecto usa librerías de terceros. Si alguna tiene un fallo conocido, la aplicación hereda ese fallo.',
    define: 'Los fallos en la cadena de suministro se producen cuando el proyecto incorpora librerías o herramientas de terceros con fallos conocidos, que la aplicación hereda sin haberlos escrito.',
    tips: [
      'Actualizar las dependencias con regularidad.',
      'Usar un archivo de bloqueo (package-lock.json, poetry.lock…) para fijar versiones.',
      'Activar avisos automáticos como Dependabot o Renovate.',
    ],
  },
  A04: {
    name: 'Fallos criptográficos',
    official: 'A04:2025 – Cryptographic Failures',
    icon: 'i-key',
    plain: 'Los datos sensibles no están bien protegidos: se cifran con algoritmos obsoletos (MD5, SHA-1, DES), viajan por HTTP sin cifrar o las claves están escritas en el código. Quien intercepte el tráfico o consiga una copia de los datos puede leerlos.',
    define: 'Los fallos criptográficos se producen cuando los datos sensibles se cifran con algoritmos obsoletos (MD5, SHA-1, DES), viajan por HTTP sin cifrar o dependen de claves escritas en el código. Quien intercepte el tráfico u obtenga una copia de los datos puede leerlos.',
    tips: [
      'Usar HTTPS en todas las comunicaciones.',
      'Usar algoritmos modernos (AES-GCM, SHA-256, bcrypt/argon2 para contraseñas).',
      'Guardar las claves fuera del código, en variables de entorno o un gestor de secretos.',
    ],
  },
  A05: {
    name: 'Inyección',
    official: 'A05:2025 – Injection',
    icon: 'i-syringe',
    plain: 'La aplicación mezcla datos del usuario con instrucciones (una consulta SQL, un comando del sistema, HTML o JavaScript) sin separarlos, y un atacante puede enviar datos que se ejecutan como parte de esas instrucciones: inyección SQL, de comandos o XSS.',
    define: 'La inyección se produce cuando la aplicación combina datos del usuario con instrucciones (una consulta SQL, un comando del sistema, HTML o JavaScript) sin separarlos, de modo que esos datos se ejecutan como parte de las instrucciones. Incluye la inyección SQL, la de comandos y el XSS.',
    tips: [
      'No mezclar nunca datos del usuario directamente con consultas SQL, comandos o HTML.',
      'Usar consultas parametrizadas y funciones que escapan los datos automáticamente.',
      'Validar la entrada con listas de valores permitidos.',
    ],
  },
  A06: {
    name: 'Diseño inseguro',
    official: 'A06:2025 – Insecure Design',
    icon: 'i-blueprint',
    plain: 'El problema no está en una línea de código, sino en cómo se pensó la aplicación: faltan protecciones básicas que deberían estar desde el principio.',
    define: 'El diseño inseguro se produce cuando faltan protecciones que debían formar parte de la aplicación desde su concepción, como límites de intentos o controles frente al abuso de una funcionalidad. El fallo no está en una línea concreta de código, sino en el planteamiento.',
    tips: [
      'Analizar cómo podría abusarse de cada funcionalidad antes de programarla.',
      'Limitar el número de intentos en inicios de sesión y formularios.',
      'Documentar cómo comunicar problemas de seguridad (SECURITY.md).',
    ],
  },
  A07: {
    name: 'Fallos de autenticación',
    official: 'A07:2025 – Authentication Failures',
    icon: 'i-user',
    plain: 'Es posible hacerse pasar por otra persona: contraseñas escritas en el código, sesiones mal protegidas o tokens que no se verifican.',
    define: 'Los fallos de autenticación se producen cuando es posible hacerse pasar por otra persona: contraseñas escritas en el código, sesiones mal protegidas o tokens que no se verifican.',
    tips: [
      'No escribir nunca contraseñas, tokens ni claves de API en el código.',
      'Verificar siempre la firma de los tokens (JWT) y usar secretos largos y aleatorios.',
      'Limitar los intentos de inicio de sesión y ofrecer doble factor (2FA).',
    ],
  },
  A08: {
    name: 'Fallos de integridad de software o datos',
    official: 'A08:2025 – Software or Data Integrity Failures',
    icon: 'i-integrity',
    plain: 'La aplicación confía en código o datos sin comprobar que no han sido manipulados: scripts de un CDN sin verificar su hash, deserialización de datos que vienen de fuera o flujos de CI que ejecutan código ajeno.',
    define: 'Los fallos de integridad de software o datos se producen cuando la aplicación confía en código o datos sin comprobar que no han sido manipulados: scripts de un CDN sin verificar su hash, deserialización de datos externos o flujos de CI que ejecutan código ajeno.',
    tips: [
      'Añadir el atributo integrity (SRI) a los scripts cargados desde CDN.',
      'No deserializar datos que vengan del usuario con formatos inseguros (pickle, unserialize…).',
      'Fijar las acciones de CI/CD a versiones concretas y revisar sus permisos.',
    ],
  },
  A09: {
    name: 'Fallos de registro y alertas',
    official: 'A09:2025 – Security Logging & Alerting Failures',
    icon: 'i-bell',
    plain: 'No se registra lo que ocurre, o se registra mal: un ataque puede pasar desapercibido, o los registros guardan datos privados (contraseñas, tarjetas).',
    define: 'Los fallos de registro y alertas se producen cuando la aplicación no registra lo que ocurre o lo registra mal, de modo que un ataque pasa desapercibido o los registros guardan datos privados (contraseñas, tarjetas).',
    tips: [
      'Registrar inicios de sesión, fallos de acceso y errores importantes.',
      'No escribir nunca contraseñas, tokens ni datos personales en los registros.',
      'Configurar alertas para actividad sospechosa.',
    ],
  },
  A10: {
    name: 'Mala gestión de condiciones excepcionales',
    official: 'A10:2025 – Mishandling of Exceptional Conditions',
    icon: 'i-zap',
    plain: 'Cuando algo falla, la aplicación reacciona mal: ignora el error, se queda en un estado inseguro o muestra detalles internos al usuario.',
    define: 'La mala gestión de condiciones excepcionales se produce cuando la aplicación reacciona mal ante un fallo: ignora el error, queda en un estado inseguro o muestra detalles internos al usuario.',
    tips: [
      'No ignorar errores en silencio: registrarlos y responder de forma segura.',
      'Mostrar mensajes genéricos al usuario; los detalles, solo en los registros.',
      'Ante un fallo, denegar el acceso en lugar de permitirlo ("fallar cerrado").',
    ],
  },
};

export const SEVERITY = {
  critical: { label: 'Crítica', weight: 25, order: 0, plain: 'Corregir de inmediato: puede explotarse fácilmente y causar mucho daño.' },
  high:     { label: 'Alta',    weight: 10, order: 1, plain: 'Grave: conviene corregirlo antes de publicar.' },
  medium:   { label: 'Media',   weight: 3,  order: 2, plain: 'Importante: conviene planificar su corrección.' },
  low:      { label: 'Baja',    weight: 0.5, order: 3, plain: 'Mejora recomendada; riesgo limitado.' },
  info:     { label: 'Info',    weight: 0,  order: 4, plain: 'Buena práctica; no es una vulnerabilidad.' },
};

export const SEV_KEYS = ['critical', 'high', 'medium', 'low', 'info'];

// ───────────── OWASP API Security Top 10 (2023) ─────────────
export const OWASP_API = {
  API1: {
    name: 'Autorización rota a nivel de objeto',
    official: 'API1:2023 – Broken Object Level Authorization',
    icon: 'i-lock',
    plain: 'La API devuelve o modifica un registro (un pedido, una factura, un perfil) solo porque alguien pide su número, sin comprobar que le pertenece.',
    define: 'La autorización rota a nivel de objeto se produce cuando la API devuelve o modifica un registro (un pedido, una factura, un perfil) a partir de su identificador, sin comprobar que pertenece a quien lo solicita.',
    tips: [
      'En cada endpoint que recibe un id, comprobar que el objeto pertenece al usuario que hace la petición.',
      'Filtrar las consultas por el usuario autenticado (WHERE owner_id = usuario_actual).',
      'Usar identificadores difíciles de adivinar (UUID), pero nunca como única protección.',
    ],
  },
  API2: {
    name: 'Autenticación rota',
    official: 'API2:2023 – Broken Authentication',
    icon: 'i-user',
    plain: 'Es posible hacerse pasar por otro usuario o por la propia aplicación: tokens sin verificar, claves de API a la vista o inicios de sesión sin protección.',
    define: 'La autenticación rota se produce cuando es posible hacerse pasar por otro usuario o por la propia aplicación: tokens sin verificar, claves de API a la vista o inicios de sesión sin protección.',
    tips: [
      'Verificar la firma y la caducidad de cada token (JWT) en el servidor.',
      'No poner nunca claves de API ni contraseñas en el código ni en la URL.',
      'Limitar los intentos de inicio de sesión y de recuperación de contraseña.',
    ],
  },
  API3: {
    name: 'Autorización rota a nivel de propiedad',
    official: 'API3:2023 – Broken Object Property Level Authorization',
    icon: 'i-file',
    plain: 'La API devuelve más campos de los necesarios (hashes de contraseñas, datos internos) o deja cambiar campos que el usuario no debería tocar, como «isAdmin» o «balance» (asignación masiva).',
    define: 'La autorización rota a nivel de propiedad se produce cuando la API devuelve más campos de los necesarios (hashes de contraseñas, datos internos) o permite modificar campos reservados, como «isAdmin» o «balance» (asignación masiva).',
    tips: [
      'No guardar directamente el cuerpo de la petición: copiar solo los campos permitidos.',
      'Definir qué campos devuelve cada respuesta en lugar de enviar el objeto completo.',
      'Usar esquemas de validación (DTO, serializadores) con listas explícitas de campos.',
    ],
  },
  API4: {
    name: 'Consumo de recursos sin límites',
    official: 'API4:2023 – Unrestricted Resource Consumption',
    icon: 'i-zap',
    plain: 'Nada impide que alguien haga miles de peticiones, pida millones de registros en una sola petición o suba archivos enormes, lo que satura el servicio o dispara la factura.',
    define: 'El consumo de recursos sin límites se produce cuando nada impide realizar miles de peticiones, solicitar millones de registros en una sola petición o subir archivos enormes, lo que satura el servicio o dispara los costes.',
    tips: [
      'Limitar las peticiones por usuario e IP (rate limiting).',
      'Fijar un tamaño máximo de página, de cuerpo de petición y de archivo.',
      'En GraphQL, limitar la profundidad y el coste de las consultas.',
    ],
  },
  API5: {
    name: 'Autorización rota a nivel de función',
    official: 'API5:2023 – Broken Function Level Authorization',
    icon: 'i-shield',
    plain: 'Un usuario normal puede llamar a funciones reservadas para administradores (borrar usuarios, ver todos los pedidos) porque el endpoint no comprueba su rol.',
    define: 'La autorización rota a nivel de función se produce cuando un usuario sin privilegios puede invocar funciones reservadas a administradores (borrar usuarios, consultar todos los pedidos) porque el endpoint no comprueba su rol.',
    tips: [
      'Denegar por defecto y exigir un rol concreto en cada ruta de administración.',
      'Agrupar las rutas de administración bajo un middleware de autorización común.',
      'Probar cada endpoint con un usuario sin privilegios.',
    ],
  },
  API6: {
    name: 'Acceso sin control a flujos de negocio sensibles',
    official: 'API6:2023 – Unrestricted Access to Sensitive Business Flows',
    icon: 'i-blueprint',
    plain: 'Funciones legítimas (comprar, reservar, comentar, invitar) se pueden automatizar a gran escala para acaparar stock, hacer spam o abusar de promociones.',
    define: 'El acceso sin control a flujos de negocio sensibles se produce cuando funciones legítimas (comprar, reservar, comentar, invitar) pueden automatizarse a gran escala para acaparar existencias, enviar spam o abusar de promociones.',
    tips: [
      'Identificar qué flujos dañarían el negocio si se automatizan.',
      'Añadir límites por cuenta, verificación (CAPTCHA) o detección de bots en esos flujos.',
      'Vigilar patrones anómalos: muchas compras seguidas, cuentas nuevas en masa…',
    ],
    manual: true,
  },
  API7: {
    name: 'Falsificación de peticiones del lado del servidor (SSRF)',
    official: 'API7:2023 – Server Side Request Forgery',
    icon: 'i-link',
    plain: 'La API descarga una URL que le pasa el usuario. Un atacante puede usarla para llegar a servicios internos que no deberían ser accesibles desde fuera.',
    define: 'La falsificación de peticiones del lado del servidor (SSRF) se produce cuando la API descarga una URL indicada por el usuario, lo que permite a un atacante alcanzar servicios internos que no deberían ser accesibles desde fuera.',
    tips: [
      'No descargar URLs que envía el usuario; si es necesario, usar una lista de dominios permitidos.',
      'Bloquear direcciones internas (127.0.0.1, 10.x, 169.254.169.254…).',
      'Desactivar las redirecciones automáticas en esas peticiones.',
    ],
  },
  API8: {
    name: 'Configuración de seguridad incorrecta',
    official: 'API8:2023 – Security Misconfiguration',
    icon: 'i-gear',
    plain: 'La API funciona, pero con ajustes peligrosos: CORS abierto, errores detallados, sin HTTPS, librerías sin actualizar o depuración activa.',
    define: 'La configuración de seguridad incorrecta se produce cuando la API se despliega con ajustes peligrosos: CORS abierto, errores detallados, ausencia de HTTPS, librerías sin actualizar o depuración activa.',
    tips: [
      'Usar configuraciones distintas para desarrollo y producción.',
      'Restringir CORS a los orígenes que realmente usan la API.',
      'Devolver errores genéricos y mantener las dependencias al día.',
    ],
  },
  API9: {
    name: 'Inventario mal gestionado',
    official: 'API9:2023 – Improper Inventory Management',
    icon: 'i-package',
    plain: 'Hay versiones antiguas, de pruebas o sin documentar de la API todavía publicadas, con menos protecciones que la versión actual.',
    define: 'El inventario mal gestionado se produce cuando siguen publicadas versiones antiguas, de pruebas o sin documentar de la API, con menos protecciones que la versión actual.',
    tips: [
      'Mantener una lista de todas las APIs, versiones y entornos publicados.',
      'Documentar la API (OpenAPI) y retirar las versiones antiguas.',
      'No exponer entornos de pruebas con datos reales.',
    ],
    manual: true,
  },
  API10: {
    name: 'Consumo inseguro de APIs de terceros',
    official: 'API10:2023 – Unsafe Consumption of APIs',
    icon: 'i-integrity',
    plain: 'La API confía ciegamente en las respuestas de otros servicios: las acepta sin cifrar, sin verificar el certificado o sin validar su contenido.',
    define: 'El consumo inseguro de APIs de terceros se produce cuando la API confía sin más en las respuestas de otros servicios: las acepta sin cifrar, sin verificar el certificado o sin validar su contenido.',
    tips: [
      'Usar siempre HTTPS y verificar los certificados al llamar a otros servicios.',
      'Validar y limitar los datos que llegan de terceros igual que los del usuario.',
      'No seguir redirecciones a ciegas y fijar tiempos máximos de espera.',
    ],
  },
};

// ───────────── OWASP Mobile Top 10 (2024) ─────────────
export const OWASP_MOBILE = {
  M1: {
    name: 'Uso indebido de credenciales',
    official: 'M1:2024 – Improper Credential Usage',
    icon: 'i-key',
    plain: 'La app lleva dentro contraseñas, claves de API o tokens. Cualquiera puede descargar la app, descomprimirla y leerlos.',
    define: 'El uso indebido de credenciales se produce cuando la app incluye contraseñas, claves de API o tokens. Cualquiera puede descargarla, descomprimirla y leerlos.',
    tips: [
      'No incluir claves secretas en la app: lo que se instala en el móvil es público.',
      'Pedir al servidor tokens de corta duración por usuario en lugar de usar claves fijas.',
      'Guardar las credenciales del usuario en el Keystore (Android) o el Keychain (iOS).',
    ],
  },
  M2: {
    name: 'Cadena de suministro insegura',
    official: 'M2:2024 – Inadequate Supply Chain Security',
    icon: 'i-package',
    plain: 'La app incluye librerías o SDK con fallos conocidos, o su proceso de compilación y publicación puede ser manipulado.',
    define: 'La cadena de suministro insegura se produce cuando la app incluye librerías o SDK con fallos conocidos, o cuando su proceso de compilación y publicación puede manipularse.',
    tips: [
      'Mantener actualizadas las librerías y SDK de terceros.',
      'Fijar versiones y revisar los permisos de los flujos de CI/CD.',
      'Proteger las claves de firma de la app fuera del repositorio.',
    ],
  },
  M3: {
    name: 'Autenticación y autorización inseguras',
    official: 'M3:2024 – Insecure Authentication/Authorization',
    icon: 'i-user',
    plain: 'La app decide en el propio móvil quién es el usuario o qué puede hacer, o el servidor no lo comprueba bien. Un atacante puede saltarse esa lógica.',
    define: 'La autenticación y autorización inseguras se producen cuando la app decide en el propio dispositivo quién es el usuario o qué puede hacer, o cuando el servidor no lo comprueba correctamente, de modo que un atacante puede eludir esa lógica.',
    tips: [
      'Hacer todas las comprobaciones de identidad y permisos en el servidor.',
      'Verificar los tokens (JWT) en el servidor y usar sesiones que caduquen.',
      'Limitar los intentos de inicio de sesión y ofrecer doble factor.',
    ],
  },
  M4: {
    name: 'Validación de entradas y salidas insuficiente',
    official: 'M4:2024 – Insufficient Input/Output Validation',
    icon: 'i-syringe',
    plain: 'La app usa datos externos (formularios, enlaces profundos, WebViews, respuestas del servidor) sin validarlos, lo que permite inyecciones o ejecutar código.',
    define: 'La validación insuficiente de entradas y salidas se produce cuando la app utiliza datos externos (formularios, enlaces profundos, WebViews, respuestas del servidor) sin validarlos, lo que permite inyecciones o la ejecución de código.',
    tips: [
      'Validar todos los datos externos, incluidos los enlaces profundos (deep links) y los Intents.',
      'Usar consultas parametrizadas en SQLite.',
      'En WebViews, desactivar JavaScript y el acceso a archivos si no son necesarios.',
    ],
  },
  M5: {
    name: 'Comunicación insegura',
    official: 'M5:2024 – Insecure Communication',
    icon: 'i-link',
    plain: 'La app envía datos sin cifrar o acepta cualquier certificado. En una wifi pública alguien puede leer o modificar lo que se envía.',
    define: 'La comunicación insegura se produce cuando la app envía datos sin cifrar o acepta cualquier certificado. En una red wifi pública, un tercero puede leer o modificar lo que se transmite.',
    tips: [
      'Usar siempre HTTPS y no permitir tráfico en claro (cleartext / ATS).',
      'No aceptar nunca todos los certificados ni desactivar la comprobación del nombre del servidor.',
      'Valorar fijar el certificado (certificate pinning) en apps sensibles.',
    ],
  },
  M6: {
    name: 'Controles de privacidad inadecuados',
    official: 'M6:2024 – Inadequate Privacy Controls',
    icon: 'i-shield',
    plain: 'La app expone datos personales: los escribe en los registros, los comparte con terceros sin necesidad o pide más permisos de los que usa.',
    define: 'Los controles de privacidad inadecuados se producen cuando la app expone datos personales: los escribe en los registros, los comparte con terceros sin necesidad o solicita más permisos de los que utiliza.',
    tips: [
      'No escribir datos personales ni tokens en los registros (Logcat, consola).',
      'Pedir solo los permisos imprescindibles y explicar para qué.',
      'Recoger los mínimos datos posibles y cumplir el RGPD.',
    ],
  },
  M7: {
    name: 'Protección insuficiente del binario',
    official: 'M7:2024 – Insufficient Binary Protections',
    icon: 'i-cpu',
    plain: 'Es fácil descompilar la app, leer su lógica o modificarla (por ejemplo, para quitar pagos o publicidad) y volver a distribuirla.',
    define: 'La protección insuficiente del binario se produce cuando resulta sencillo descompilar la app, leer su lógica o modificarla (por ejemplo, para eliminar pagos o publicidad) y volver a distribuirla.',
    tips: [
      'Activar la ofuscación y reducción de código (R8/ProGuard) en las versiones de publicación.',
      'No guardar lógica ni secretos críticos solo en la app.',
      'Valorar la detección de manipulación o root/jailbreak en apps sensibles.',
    ],
  },
  M8: {
    name: 'Configuración de seguridad incorrecta',
    official: 'M8:2024 – Security Misconfiguration',
    icon: 'i-gear',
    plain: 'La app se publica con ajustes peligrosos: modo depuración, copias de seguridad sin cifrar, componentes accesibles para otras apps o servicios en la nube abiertos.',
    define: 'La configuración de seguridad incorrecta se produce cuando la app se publica con ajustes peligrosos: modo de depuración, copias de seguridad sin cifrar, componentes accesibles para otras apps o servicios en la nube abiertos.',
    tips: [
      'Desactivar la depuración en la versión publicada.',
      'Marcar como no exportados los componentes que no deban usar otras apps.',
      'Revisar las reglas de Firebase y otros servicios en la nube.',
    ],
  },
  M9: {
    name: 'Almacenamiento de datos inseguro',
    official: 'M9:2024 – Insecure Data Storage',
    icon: 'i-file',
    plain: 'La app guarda tokens, contraseñas o datos personales en sitios que otras apps o alguien con el móvil puede leer: preferencias, archivos o bases de datos sin cifrar.',
    define: 'El almacenamiento de datos inseguro se produce cuando la app guarda tokens, contraseñas o datos personales donde otras apps o quien tenga el dispositivo pueden leerlos: preferencias, archivos o bases de datos sin cifrar.',
    tips: [
      'Guardar los secretos en el Keystore/EncryptedSharedPreferences (Android) o el Keychain (iOS).',
      'No usar SharedPreferences, UserDefaults ni AsyncStorage para tokens o contraseñas.',
      'No crear nunca archivos legibles por todas las apps.',
    ],
  },
  M10: {
    name: 'Criptografía insuficiente',
    official: 'M10:2024 – Insufficient Cryptography',
    icon: 'i-lock',
    plain: 'Los datos se cifran con algoritmos antiguos (MD5, DES, ECB), con claves escritas en el código o con números aleatorios predecibles.',
    define: 'La criptografía insuficiente se produce cuando los datos se cifran con algoritmos antiguos (MD5, DES, ECB), con claves escritas en el código o con números aleatorios predecibles.',
    tips: [
      'Usar AES-GCM o ChaCha20-Poly1305 y las APIs criptográficas de la plataforma.',
      'Generar las claves en el Keystore/Keychain, nunca en el código.',
      'Usar SecureRandom / SecRandomCopyBytes para valores aleatorios.',
    ],
  },
};

// Hallazgos que no encajan en ninguna categoría de una lista.
const OTHER = (list) => ({
  name: 'Fuera de esta lista',
  official: `No está en el ${list}`,
  icon: 'i-info',
  plain: `Este problema no corresponde a ninguna categoría del ${list}, pero sigue siendo un riesgo real que conviene corregir.`,
  tips: [],
});

// En inglés, nombres, explicaciones y consejos salen de js/en/owasp.js (el nombre oficial ya está en inglés)
if (lang === 'en') {
  for (const list of [OWASP, OWASP_API, OWASP_MOBILE]) for (const [k, c] of Object.entries(list)) Object.assign(c, CATS_EN[k]);
  for (const [k, s] of Object.entries(SEVERITY)) Object.assign(s, SEVERITY_EN[k]);
}
const other = (list) => (lang === 'en' ? { ...OTHER(list), ...OTHER_EN(list) } : OTHER(list));

/** Las tres listas. `cats` incluye la categoría OTRO (solo se muestra si tiene hallazgos). */
export const STANDARDS = {
  web: { label: 'Web', title: 'OWASP Top 10 (2025)', short: 'Top 10 Web', cats: { ...OWASP, OTRO: other('Top 10 Web') } },
  api: { label: 'API', title: 'OWASP API Security Top 10 (2023)', short: 'API Top 10', cats: { ...OWASP_API, OTRO: other('API Security Top 10') } },
  mobile: { label: lang === 'en' ? 'Mobile' : 'Móvil', title: 'OWASP Mobile Top 10 (2024)', short: 'Mobile Top 10', cats: { ...OWASP_MOBILE, OTRO: other('Mobile Top 10') } },
};
export const STD_KEYS = ['web', 'api', 'mobile'];

// Equivalencia por defecto según la categoría web, y excepciones por regla.
const DEFAULT_MAP = {
  A01: { api: 'API5', mobile: 'M3' },
  A02: { api: 'API8', mobile: 'M8' },
  A03: { api: 'API8', mobile: 'M2' },
  A04: { api: 'API8', mobile: 'M10' },
  A05: { api: 'OTRO', mobile: 'M4' },
  A06: { api: 'OTRO', mobile: 'OTRO' },
  A07: { api: 'API2', mobile: 'M3' },
  A08: { api: 'OTRO', mobile: 'M4' },
  A09: { api: 'OTRO', mobile: 'OTRO' },
  A10: { api: 'API8', mobile: 'M8' },
};
const RULE_MAP = {
  'secret-private-key': { mobile: 'M1' },
  'file-key': { mobile: 'M1' },
  'ac-ssrf': { api: 'API7', mobile: 'M4' },
  'ac-path-traversal-js': { api: 'OTRO', mobile: 'M4' },
  'ac-path-traversal-py': { api: 'OTRO', mobile: 'M4' },
  'ac-php-include': { api: 'OTRO', mobile: 'M4' },
  'ac-php-include-var': { api: 'OTRO', mobile: 'M4' },
  'ac-open-redirect': { api: 'OTRO', mobile: 'M4' },
  'ac-csrf-disabled': { api: 'OTRO', mobile: 'OTRO' },
  'ac-firebase-open': { api: 'API1', mobile: 'M8' },
  'ac-public-bucket': { api: 'API8', mobile: 'M8' },
  'ac-chmod-777': { api: 'API8', mobile: 'M9' },
  'ac-gha-permissions': { api: 'API8', mobile: 'M2' },
  'cfg-cookie-insecure': { api: 'API2' },
  'crypto-tls-off': { api: 'API10', mobile: 'M5' },
  'crypto-http': { api: 'API10', mobile: 'M5' },
  'web-no-https': { mobile: 'M5' },
  'web-mixed': { mobile: 'M5' },
  'web-form-http': { mobile: 'M5' },
  'int-gha-unpinned': { mobile: 'M2' },
  'int-gha-prt': { mobile: 'M2' },
  'inj-gha-script': { mobile: 'M2' },
  'docker-add-url': { mobile: 'M2' },
  'int-sri': { mobile: 'OTRO' },
  'log-sensitive': { mobile: 'M6' },
  'exc-empty-catch': { api: 'OTRO', mobile: 'OTRO' },
  'exc-bare-except': { api: 'OTRO', mobile: 'OTRO' },
  'repo-no-rate-limit': { api: 'API4', mobile: 'M3' },
  'file-db': { mobile: 'M9' },
};
const CREDENTIAL = /^secret-|^file-credentials$|^docker-secret-env$|^auth-default-creds$/;

/** Categoría del hallazgo en cada lista: { web, api, mobile }. */
export function classify(f) {
  const d = DEFAULT_MAP[f.cat] || { api: 'OTRO', mobile: 'OTRO' };
  const r = RULE_MAP[f.rule] || {};
  return {
    web: f.cat,
    api: f.api || r.api || d.api,
    mobile: f.mobile || r.mobile || (CREDENTIAL.test(f.rule) ? 'M1' : d.mobile),
  };
}

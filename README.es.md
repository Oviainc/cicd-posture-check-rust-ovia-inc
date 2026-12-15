# Verificador de postura de compromiso CI/CD, versión en Rust

Un verificador de postura local y sin conexión para una
organización de GitHub y la configuración de CI que rodea a la
organización. Un solo binario de Rust autónomo, sin
dependencias, sin acceso a la red. Nada de lo que se entrega al
verificador sale de la máquina.

Esta versión es una conversión fiel del verificador de OVIA en
Python `cicd_posture_check`. La lógica de las comprobaciones,
el texto de los hallazgos, las severidades, los veredictos y
los códigos de salida coinciden con el original ante las
mismas entradas, lo que queda probado por un arnés de
comparación que ejecuta ambas versiones lado a lado (ver
Pruebas más abajo). La conversión cambia el entorno de
ejecución, nunca las comprobaciones.

**El inventario lo exporta y lo entrega el operador.** Un
operador exporta o arma un inventario JSON de su propia
organización, que cubre miembros, tokens, repositorios,
valores predeterminados de flujos de trabajo, entornos y
secretos, y entrega el archivo al verificador. El verificador
no comprueba nada en vivo: sin llamadas a la API de GitHub,
sin sondeos en vivo, sin uso de credenciales. Cada veredicto
describe el inventario entregado, exactamente como fue
entregado, y nada más allá del inventario entregado.

## El caso que codifica el verificador

Resumen del caso, según la divulgación pública de 1Password
del incidente de noviembre de 2026 (investigación iniciada el
19 de noviembre de 2026; volver a consultar la propia
divulgación para actualizaciones, correcciones y hallazgos
posteriores): la cuenta corporativa de GitHub de un empleado
quedó comprometida. Esa única cuenta alcanzó el código
fuente, permitió empujar código malicioso hacia servicios
internos, abrió el acceso CI/CD y descargó un subconjunto de
metadatos administrativos de clientes. El contenido de las
bóvedas nunca fue accesible, por diseño, el producto se
mantuvo. La canalización alrededor del producto no se
mantuvo.

La lección que codifica el verificador: un compromiso deja de
ser un evento de una sola cuenta cuando una cuenta concentra
acceso permanente, derechos de empuje hacia rutas de
producción, tokens amplios y secretos de CI al alcance. Cada
comprobación siguiente corresponde a un paso de esa ruta.

## Uso

```bash
cargo build --release
./target/release/cicd-posture-check --inventory ruta/al/inventario.json
./target/release/cicd-posture-check ruta/al/inventario.json
./target/release/cicd-posture-check --inventory ruta/al/inventario.json --json
```

En `samples/` se incluyen ejemplos listos para usar:

```bash
./target/release/cicd-posture-check --inventory samples/weak-posture-org.json
./target/release/cicd-posture-check --inventory samples/hardened-org.json
```

Códigos de salida: `1` cuando existe algún hallazgo crítico,
`0` en caso contrario, `2` ante un error de uso o de entrada.
Con `--json`, el informe se imprime como JSON analizable, con
resultados por comprobación, conteos de hallazgos, la
puntuación y el veredicto.

Salida de ejemplo, muestra de postura débil (recortada):

```text
[FLAG] Single-account blast radius
       (critical) SSO is not enforced for the organisation...
       (critical) owner a.founder holds standing owner access with
       two-factor authentication disabled...
[FLAG] Unprotected release paths
       (critical) Repo backend-api: unprotected default branch
       combined with zero required reviews...
Score: 0 of 8 checks passed.
Findings: 6 critical, 14 high, 5 medium, 0 unknown.
Overall: FINDINGS TO CLOSE
```

Los informes mismos se mantienen en inglés, exactamente como
en el original, porque los textos de los hallazgos forman
parte del comportamiento del verificador.

## Esquema del inventario

El nivel superior es un solo objeto JSON. Un campo ausente
del inventario se trata como **desconocido** y se marca con
honestidad, nunca se aprueba en silencio, porque un hueco en
la exportación no es prueba de un control.

```json
{
  "organisation": {
    "sso_enforced": true,
    "two_factor_required": true,
    "member_count": 38
  },
  "members": [
    {"login": "a.founder", "role": "owner",
     "two_factor_enabled": true, "last_active_days": 2,
     "outside_collaborator": false}
  ],
  "tokens": [
    {"type": "fine-grained PAT", "scopes": ["contents:read"],
     "age_days": 40, "expires": true, "owner": "c.dev"}
  ],
  "repos": [
    {"name": "backend-api", "visibility": "private",
     "production": true,
     "branch_protection": {
       "protected": true, "required_reviews": true,
       "required_review_count": 2, "codeowners_enforced": true,
       "signed_commits_required": true},
     "default_workflow_permissions": "read",
     "actions_policy": "selected",
     "third_party_actions": [
       {"uses": "actions/checkout", "pinned_to": "sha"}],
     "self_hosted_runners": false, "public_repo": false,
     "environments": [
       {"name": "production", "required_reviewers": true,
        "secrets_count": 6}],
     "secrets": [{"name": "DEPLOY_TOKEN", "last_rotated_days": 60}]}
  ]
}
```

Notas sobre los campos:

- `members[].role` admite `owner`, `admin` o `member`.
- `tokens[].type` admite `classic PAT`, `fine-grained PAT`,
  `deploy key` o `app token`. Un campo opcional `tokens[].repo`
  nombra el repositorio al que pertenece una clave de
  despliegue.
- `repos[].production` es un marcador opcional de repositorio
  de publicación o de producción. Cuando el marcador está
  ausente, un repositorio con un entorno llamado `production`
  cuenta como repositorio de producción.
- `repos[].actions_policy` admite `all`, `selected` o
  `local only`.
- `third_party_actions[].pinned_to` admite `sha`, `tag` o
  `branch`.
- `public_repo` puede omitirse cuando `visibility` indica
  `public` o `private`; el verificador lee cualquiera de los
  dos campos.

## Las ocho comprobaciones, vinculadas a la ruta del incidente

1. **Radio de impacto de una sola cuenta**, el paso de la
   cuenta comprometida. Marca propietarios y administradores
   sin autenticación de dos factores, la 2FA no exigida en
   toda la organización y el SSO no aplicado. La severidad
   sube a crítica cuando las debilidades se combinan: SSO
   desactivado junto con la ausencia de exigencia de 2FA en
   toda la organización, o una cuenta privilegiada sin 2FA en
   una organización que no exige 2FA.
2. **Acceso obsoleto**, un acceso permanente que nadie vigila.
   Los miembros y colaboradores externos inactivos por más de
   90 días se marcan en alto; los propietarios y
   administradores inactivos por más de 90 días se marcan en
   crítico.
3. **Tokens demasiado amplios**, las claves que una cuenta
   comprometida deja atrás. Los PAT clásicos con alcances
   `repo` o `admin` se marcan en alto; los tokens sin fecha de
   caducidad se marcan en alto; las claves de despliegue con
   acceso de escritura se marcan en alto; los tokens de más de
   180 días se marcan en medio.
4. **Rutas de publicación sin protección**, el paso del
   empuje. Rama predeterminada sin protección, cero revisiones
   exigidas, CODEOWNERS no aplicado y commits sin firma
   permitidos se marcan cada uno en alto; la rama sin
   protección combinada con cero revisiones exigidas se marca
   en crítico.
5. **Valores predeterminados de permisos de CI**, la puerta
   CI/CD abierta. Los permisos predeterminados del token de
   flujo de trabajo fijados en `write` se marcan en alto; una
   política de acciones en `all` se marca en medio.
6. **Acciones de terceros sin fijar**, código de terceros
   dentro de la canalización. Las acciones fijadas a una
   etiqueta o a una rama en lugar de un SHA de commit completo
   se marcan en medio, y en alto en repositorios de
   producción.
7. **Ejecutores autoalojados en repositorios públicos**: el
   código de solicitudes de extracción de bifurcaciones que se
   ejecuta en las máquinas del propio operador se marca en
   crítico.
8. **Barreras de entorno y rotación de secretos**, los
   secretos de CI al alcance. Un entorno de producción con
   secretos y sin revisores exigidos se marca en alto; un
   secreto sin rotar por más de 365 días se marca en medio.

## Veredictos y puntuación

El informe puntúa las comprobaciones superadas sobre ocho,
enumera cada hallazgo con la evidencia del inventario que lo
respalda, y cierra con uno de dos veredictos:

- **POSTURE HOLDS ON SUPPLIED INVENTORY**: ningún hallazgo
  crítico ni alto. Los hallazgos medios y desconocidos se
  imprimen igualmente y siguen contando contra la puntuación.
- **FINDINGS TO CLOSE**: al menos un hallazgo crítico o alto,
  enumerado por completo.

La salvedad se imprime con cada informe: el veredicto cubre
solo el inventario entregado, y la sesión activa de una
cuenta comprometida no es visible para un análisis de
postura.

## Límites documentados

- **Solo datos entregados.** El verificador lee un solo
  archivo JSON. Datos de exportación erróneos o antiguos
  producen un veredicto erróneo o antiguo, y todo lo que la
  exportación omitió queda sin examinar.
- **Postura, no detección.** El verificador no puede ver una
  sesión activa, un token en uso, un empuje ya realizado ni
  ningún comportamiento en tiempo de ejecución. Un veredicto
  favorable no es prueba de que no haya un compromiso en
  curso.
- **Forma GitHub.** El esquema modela organizaciones de
  GitHub y GitHub Actions. Otras forjas y sistemas de CI
  necesitan un inventario traducido al esquema, y las
  decisiones de traducción pertenecen al operador.
- **Umbrales declarados, no ocultos.** 90 días para el acceso
  obsoleto, 180 días para la edad de los tokens, 365 días
  para la rotación de secretos. Los operadores con umbrales
  más estrictos deberían leer los hallazgos medios como
  invitaciones a actuar, no como aprobaciones.
- **Marcado de producción.** Las comprobaciones que ponderan
  repositorios de producción dependen del marcador
  `production` o de un entorno llamado `production` en el
  inventario. Un repositorio de producción sin marcar puntúa
  como repositorio común en las comprobaciones donde la
  severidad depende del marcado.
- **Juicio de patrón, no prueba.** Una marca afirma que el
  inventario entregado coincide con un paso de la ruta de
  compromiso divulgada. Cerrar un hallazgo sigue exigiendo
  una decisión humana sobre el sistema en vivo, seguida de
  una exportación nueva y una ejecución nueva.

## Orden de corrección

Cerrar primero los hallazgos críticos: cuentas privilegiadas
sin 2FA bajo una política de organización débil, propietarios
obsoletos, ramas sin protección con cero revisiones exigidas
y ejecutores autoalojados en repositorios públicos. Después
los hallazgos altos: tokens amplios y sin caducidad, valores
predeterminados de escritura en CI, entornos de producción
sin revisores. Fijar cada acción de terceros a un SHA de
commit completo, rotar los secretos que superen el año, y
retirar el acceso de las cuentas inactivas por más de 90
días, o registrar una excepción nombrada con fecha de
revisión.

## Pruebas

Las pruebas de Rust cubren las comprobaciones centrales, la
regla de honestidad ante campos ausentes, el cálculo de la
puntuación, ambas muestras y los códigos de salida de la
interfaz de línea de comandos:

```bash
cargo test
```

El arnés de comparación ejecuta el binario de Rust y el
original en Python lado a lado sobre el conjunto completo de
casos que construye la suite unitaria original, en modo JSON
y en modo texto, y compara códigos de salida y salidas:

```bash
python3 compare_with_original.py
```

## Fuentes

- La divulgación pública de 1Password del incidente de
  noviembre de 2026 (investigación iniciada el 19 de noviembre
  de 2026). El resumen del caso anterior sigue la divulgación;
  volver a consultar la divulgación para actualizaciones
  antes de confiar en cualquier detalle.

¿Preguntas?

Licencia: desarrollado por OVIA; OVIA conserva todos los derechos de licencia. La cobertura comercial se licencia directamente por OVIA mediante tarifas de licencia o condiciones mensuales. La herramienta en sí no se vende.

Creado por Ovia Inc.

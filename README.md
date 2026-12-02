# Informe de incidente de ciberseguridad

*Gestión de un incidente: filtración de datos por acceso indebido a la base de datos*

**Autor/a:** [Nombre y apellidos] · **Curso:** [Curso] · **Fecha de entrega:** [Fecha]

## Índice

- [Resumen ejecutivo](#resumen-ejecutivo)
- [0. Introducción, caso y supuestos](#0-introducción-caso-y-supuestos)
- [1. Prevención y concienciación (15 %)](#1-prevención-y-concienciación-15-)
- [2. Detección y auditoría (20 %)](#2-detección-y-auditoría-20-)
- [3. Investigación y análisis (20 %)](#3-investigación-y-análisis-20-)
- [4. Respuesta y recuperación (20 %)](#4-respuesta-y-recuperación-20-)
- [5. Notificación y organismos de respuesta (15 %)](#5-notificación-y-organismos-de-respuesta-15-)
- [6. Simulación y defensa (10 %)](#6-simulación-y-defensa-10-)
- [7. Conclusiones, herramientas, resultados y fuentes](#7-conclusiones-herramientas-resultados-y-fuentes)

## Resumen ejecutivo

El 16/10/2026, a las 02:47, un atacante accedió a la base de datos de Mercado Norte S.L. con unas credenciales que un desarrollador había publicado por error en un repositorio público de GitHub el 05/10/2026. Durante 1 hora y 33 minutos modificó y borró datos de pedidos y clientes (unas 1.400 operaciones de UPDATE y DELETE en la simulación). El script de monitorización lo detectó a las 09:15 y el equipo de respuesta contuvo el acceso a las 09:40.

**Impacto.** Integridad y disponibilidad afectadas de forma confirmada. La confidencialidad queda en duda: sin auditoría de lecturas no se puede demostrar ni descartar que se copiaran datos personales, por lo que el caso se trata como brecha de datos personales.

**Causa.** Un secreto escrito en el código, sin revisión ni escaneo previo, en un repositorio público, con una cuenta de BD de permisos excesivos y un servidor accesible desde internet.

**Respuesta.** Contención, preservación de evidencias con SHA-256, rotación de credenciales, eliminación de puertas traseras, restauración con la copia más el binlog y notificación a la AEPD dentro de las 72 horas.

**Recomendaciones clave.** Gestor de secretos y `.env` fuera de Git, gitleaks en el hook y en el CI, mínimo privilegio, BD en red privada con lista de IP, auditoría activada y copias probadas con regularidad.

## 0. Introducción, caso y supuestos

### 0.1 La empresa y su arquitectura

Mercado Norte S.L. es una pyme ficticia de unos 60 empleados que vende productos por internet. Su negocio depende de una aplicación de pedidos con backend propio que guarda clientes, productos y pedidos en una base de datos MariaDB alojada en un proveedor cloud. El código de la aplicación se mantiene en un repositorio de GitHub que, por un error de configuración, es público.

| Componente | Descripción |
|---|---|
| Aplicación de pedidos | Frontend web y backend propio que atiende las compras de los clientes |
| Base de datos | MariaDB en la nube, con las tablas de clientes, productos y pedidos |
| Repositorio | GitHub, visibilidad pública |
| Cuenta de BD de la aplicación | Un único usuario con permisos amplios (lectura, escritura y borrado) |
| Monitorización | Script propio en Python que resume la actividad diaria de la BD |
| Copias de seguridad | Existen, pero están desactualizadas y nunca se han probado |

### 0.2 Cronología resumida del incidente

Las fechas y horas son ficticias y sirven para dar coherencia a todo el informe.

| Fecha y hora | Hecho |
|---|---|
| 05/10/2026, 18:40 | Un desarrollador sube al repositorio público un fichero con la dirección de la BD, el usuario y la contraseña escritos en el código |
| 16/10/2026, 02:47 | Un atacante se conecta a la BD desde una IP desconocida usando esas credenciales |
| 16/10/2026, 02:47 a 04:20 | Ejecuta un volumen anómalo de UPDATE y DELETE sobre las tablas de pedidos y clientes |
| 16/10/2026, 09:15 | El script de monitorización marca el día como anómalo y se declara el incidente |
| 16/10/2026, 09:40 | Se constituye el equipo de respuesta y empieza la contención |
| 19/10/2026, 09:15 | Vence el plazo de 72 horas del artículo 33 del RGPD, contado desde la constancia de la brecha |

El repositorio estuvo expuesto unos 11 días antes del acceso. En ese tiempo cualquiera pudo copiar las credenciales; los bots que rastrean GitHub las suelen localizar en minutos.

### 0.3 Supuestos del escenario

- **Exposición.** El repositorio público contiene tres datos escritos en el código: la ruta (host o endpoint) de la BD en la nube, el usuario y la contraseña. El fichero que los contiene no debió subirse nunca.
- **Detección.** Picos anómalos de tráfico y de consultas que marca el script propio de monitorización.
- **Acciones del atacante.** Modificación y borrado de datos. La exfiltración no está confirmada al inicio.
- **Copias de seguridad.** Existen, pero están desactualizadas y sin probar.
- **Logs disponibles.** Binary log activado, log de errores y de conexiones, firewall perimetral con registros básicos y registros de conexión del proveedor cloud. El general log estaba desactivado y no había auditoría.
- **Por qué esta elección de logs.** El binlog permite reconstruir los UPDATE y DELETE y hacer recuperación a un punto en el tiempo. Sin general log no se pueden demostrar las lecturas, así que la exfiltración queda como duda. Eso justifica tratar el caso como brecha por prudencia y da juego a la simulación.

### 0.4 Alcance y limitaciones del laboratorio

La parte práctica se hace con una MariaDB instalada en Windows (dentro de una máquina virtual de VirtualBox), con el binlog activado, y con scripts en Python y PowerShell, sin Docker. Los comandos SQL lanzados desde el cliente `mysql` hacen de atacante. Este laboratorio representa a la BD en la nube. Hay diferencias que conviene tener presentes:

- Los registros del proveedor cloud y del firewall perimetral se describen, pero no se generan en el laboratorio.
- La tabla `registro_actividad`, de la que se alimenta el script, es un recurso del laboratorio. En un entorno real esa información vendría de un plugin de auditoría (como `server_audit` de MariaDB) o del general log. El binlog no registra los SELECT.
- Los datos son simulados: se demuestra el método, no el rendimiento en un entorno real.

## 1. Prevención y concienciación (15 %)

### 1.1 Riesgos y amenazas

El incidente nace de una cadena de fallos, no de uno solo:

- **Secretos en el código.** Host, usuario y contraseña escritos en un fichero versionado. Todo lo que se sube a Git queda en el historial, aunque se borre después.
- **Repositorio público.** Hace que el error sea visible para cualquiera, y para los bots que buscan credenciales de forma automática.
- **Falta de revisión de código y de escaneo de secretos.** Nadie revisó el commit y no había ninguna herramienta que lo bloqueara.
- **Permisos excesivos de la cuenta de BD.** La aplicación usaba un usuario con capacidad de borrar y modificar todo. Una cuenta con mínimo privilegio habría limitado el daño.
- **BD accesible desde internet.** El endpoint aceptaba conexiones desde cualquier IP, sin lista de direcciones permitidas.
- **Copias de seguridad sin probar.** Convierten un incidente de integridad en un problema de recuperación mucho mayor.
- **Sin auditoría de lecturas.** Impide saber si hubo exfiltración.

La causa raíz es de proceso y de cultura (falta de normas y de formación), no solo técnica.

### 1.2 Normas de seguridad para puestos y desarrollo

1. **Ningún secreto en el código.** Las credenciales se leen de variables de entorno.
2. **`.env` + `.gitignore` desde el primer commit.** El `.env` real nunca se sube; se versiona un `.env.example` con los nombres de las variables y sin valores.
3. **Gestor de secretos en producción.** Variables inyectadas desde el hosting o un gestor de secretos (por ejemplo AWS Secrets Manager, Azure Key Vault o HashiCorp Vault), con control de acceso y rotación.
4. **Mínimo privilegio.** La cuenta de la aplicación solo tiene los permisos que necesita, y no puede alterar la estructura de la BD ni gestionar usuarios.
5. **Credenciales distintas por entorno.** Las de desarrollo no sirven en producción.
6. **Revisión de código obligatoria** mediante pull request antes de fusionar en la rama principal.
7. **Escaneo automático de secretos**: hook pre-commit local y escaneo en el CI, con gitleaks o con el agente de seguridad propio descrito en el apartado 4.5.
8. **Repositorios privados por defecto.** Hacer público un repositorio requiere aprobación.
9. **BD fuera de internet.** Acceso solo desde IP permitidas, con TLS obligatorio.
10. **Auditoría activada** (plugin de auditoría o general log) y logs enviados a un sistema externo.
11. **Copias de seguridad** automáticas, con prueba de restauración periódica.

### 1.3 Plan de formación y concienciación

| Destinatarios | Contenido | Formato y frecuencia |
|---|---|---|
| Todo el personal (60 personas) | Contraseñas, phishing, qué es un dato personal, cómo y a quién comunicar una incidencia | Sesión de 1 hora al incorporarse y recordatorio anual |
| Desarrollo | Gestión de secretos, `.env`, gitleaks, mínimo privilegio, revisión de código segura | Taller práctico de 3 horas, con repaso semestral |
| Administración de sistemas y BD | Hardening de MariaDB, listas de IP, auditoría, copias y restauración | Taller técnico y simulacro anual de restauración |
| Dirección | Obligaciones del RGPD, notificación de brechas, coste de un incidente | Sesión ejecutiva anual |

Complementos: una campaña de carteles, simulacros de incidente (como el del apartado 6) y una medición de resultados: número de secretos detectados por el escáner y tiempo medio de comunicación de una incidencia.

### 1.4 Cartel y guía de buenas prácticas sobre secretos

**Cartel (para la sala de desarrollo)**

> **Un secreto en el código es un secreto de todos.**
> 1. Las contraseñas viven en `.env`, nunca en el código.
> 2. Comprueba que `.env` está en `.gitignore` antes de tu primer commit.
> 3. Si subes un secreto por error: **avisa y cámbialo**. Borrarlo no basta.
> 4. Si dudas, deja que gitleaks revise el commit.

**Guía de buenas prácticas (resumen)**

- *Antes de empezar:* crear `.gitignore` con `.env` y `.env.example` con las variables vacías.
- *Durante el desarrollo:* leer los secretos con `os.environ` o una librería como `python-dotenv`. Nunca poner credenciales en el frontend: lo que descarga el navegador es visible.
- *Antes de subir:* pasar el hook pre-commit y revisar el `git diff`.
- *Si ocurre un fallo:* rotar la credencial de inmediato, avisar al responsable de seguridad y, después, limpiar el historial.

### 1.5 Criptografía aplicada al caso

| Concepto | Qué es | Aplicación en el caso |
|---|---|---|
| Cifrado simétrico (por ejemplo AES) | Una misma clave cifra y descifra; es rápido | Protege los datos en reposo (disco de la BD, copias de seguridad) y el tráfico una vez establecida la sesión TLS. Habría cifrado las copias que se guardan |
| Cifrado asimétrico (por ejemplo RSA, curvas elípticas) | Par de claves, pública y privada | Autentica al servidor de BD y permite intercambiar claves de forma segura al abrir la conexión |
| Función hash (por ejemplo bcrypt, Argon2, SHA-256) | Resumen de longitud fija, irreversible | Las contraseñas de los clientes deben guardarse como hash con sal y algoritmo lento, de modo que una filtración de la tabla de usuarios no revele las contraseñas. SHA-256 se usa también para comprobar la integridad de las evidencias |
| Certificado digital | Vincula una clave pública con una identidad, firmado por una autoridad | El certificado del servidor MariaDB permite al cliente comprobar que se conecta a la BD real y no a un impostor |
| Firma electrónica | Prueba la autoría e integridad con la clave privada | Firmar los commits y las evidencias del informe asegura quién las produjo y que no se han alterado |
| PKI | Infraestructura de autoridades, certificados y revocación | Gestiona los certificados de la BD y de la aplicación, incluida su revocación si se comprometen |
| Diffie-Hellman | Acuerdo de claves sobre un canal inseguro | Es la base del intercambio de claves efímeras en TLS hacia la BD, que da secreto perfecto hacia adelante: capturar tráfico hoy no permite descifrarlo mañana |

**Cómo encajan estas piezas en una conexión TLS a la BD.** Cuando la aplicación se conecta a MariaDB con TLS ocurre una secuencia en la que se combinan casi todos los conceptos anteriores:

1. El servidor presenta su **certificado digital**, firmado por una autoridad de la **PKI** en la que el cliente confía. Así la aplicación comprueba que habla con la BD real.
2. Cliente y servidor acuerdan una clave de sesión mediante **Diffie-Hellman** efímero, de modo que ni siquiera una clave privada robada más adelante permite descifrar el tráfico ya capturado.
3. La **criptografía asimétrica** sirve para autenticar al servidor y firmar el intercambio.
4. El resto de la sesión se protege con **cifrado simétrico**, mucho más rápido.
5. Las funciones **hash** aseguran la integridad de cada mensaje.

**Por qué importa el hash de contraseñas en este caso.** Si el atacante hubiera copiado la tabla de clientes, la diferencia entre guardar contraseñas en claro, con un hash rápido sin sal o con Argon2 o bcrypt con sal es la diferencia entre una catástrofe y un daño acotado. Con un algoritmo lento y una sal única por usuario, cada contraseña debe atacarse por separado y con un coste elevado. Por eso se asume en el apartado 5.2 que las contraseñas de los clientes estaban protegidas así, y por eso, aun así, se recomienda forzar su cambio si se confirma la lectura de datos.

**Cifrado en reposo y copias de seguridad.** El cifrado simétrico del disco y de las copias no habría impedido el uso de las credenciales robadas (la BD descifra los datos para quien se autentica), pero sí habría protegido las copias y los ficheros del binlog si el atacante hubiera llegado al almacenamiento. La clave debe guardarse en un gestor de secretos, nunca junto a los datos cifrados.

Idea clave: la criptografía no habría evitado este incidente, porque el atacante tenía credenciales válidas. Sí habría reducido el daño (copias cifradas, contraseñas de clientes con hash) y habría protegido el canal (TLS).

### Práctica 1: hook pre-commit con el agente de seguridad

Aquí demuestro que un commit con credenciales queda bloqueado antes de entrar en el historial, usando el hook del agente de seguridad propio descrito en el apartado 4.5. El hook revisa con las reglas del agente los ficheros que se van a subir y cancela el commit si encuentra un secreto escrito en el código.

1. Preparo un repositorio de prueba con el agente y le instalo el hook:

```
cd agente-seguridad-ollama
git init
git config user.name "Tu nombre"
git config user.email "tu@correo.com"
copy hooks\pre-commit .git\hooks\pre-commit
```

2. Intento subir un fichero de prueba con credenciales inventadas (contraseña de BD, clave de API, token y URL con usuario y contraseña escritos en el código):

```
git add pruebas\prueba_tienda.py
git commit -m "prueba con credenciales"
```

El commit se bloquea: el hook muestra qué secretos ha encontrado y en qué línea.

![Commit bloqueado por el hook: el agente lista los secretos encontrados](capturas/22_hook_commit_bloqueado.png)

3. Corrijo el fallo: en lugar de escribir la contraseña en el código, se lee de una variable de entorno, y repito el commit:

```
git reset
echo import os> app_corregida.py
echo DB_PASSWORD = os.environ["DB_PASSWORD"]>> app_corregida.py
git add app_corregida.py
git commit -m "secreto leido del entorno"
```

Esta vez el commit se realiza.

![Commit correcto una vez que el secreto se lee del entorno](capturas/23_hook_commit_correcto.png)

**Qué ha pasado:** el hook bloquea el primer commit y lo hace antes de que el secreto entre en el historial de Git, que es justo lo que no ocurrió en el incidente. Tras leer la contraseña de una variable de entorno, el agente ya no la marca y el commit pasa. Es un control técnico que no depende de que alguien se acuerde de revisar el código. Su limitación es que solo aplica las reglas (sin IA) y que cada persona debe instalar el hook en su copia del repositorio, por lo que conviene reforzarlo con un escaneo en el CI. *(Ajusta este texto a lo que veas en tus capturas.)*


## 2. Detección y auditoría (20 %)

### 2.1 Clasificación y gravedad

Se clasifica el incidente como **grave**, y se trata como **brecha de seguridad de datos personales** por prudencia, porque afecta a las tres dimensiones de la tríada CIA:

| Dimensión | Afectación | Justificación |
|---|---|---|
| Confidencialidad | Posible, no confirmada | El atacante accedió con credenciales válidas a tablas con datos personales (nombre, dirección, correo, historial de pedidos). Sin general log no se pueden demostrar las lecturas |
| Integridad | Confirmada | Modificación de registros con UPDATE |
| Disponibilidad | Confirmada | Borrado de registros de pedidos y clientes que interrumpe la operativa |

Según el RGPD, una brecha incluye la destrucción, pérdida, alteración o acceso no autorizado a datos personales (art. 4.12). Que haya dudas sobre la exfiltración no excluye la brecha: la integridad y la disponibilidad ya están comprometidas. El riesgo para los afectados se valora como **probable**, por el tipo de datos y por haber un tercero con acceso no autorizado durante horas.

### 2.2 Sistemas y servicios afectados

| Sistema | Afectación |
|---|---|
| Base de datos MariaDB en la nube | Acceso no autorizado, datos modificados y borrados |
| Proveedor cloud | Registros de conexión útiles como evidencia; reglas de red deficientes |
| Aplicación de pedidos | Datos inconsistentes y posible caída o errores de servicio |
| Repositorio de GitHub | Origen de la exposición; el historial contiene el secreto |
| Cuenta de BD de la aplicación | Comprometida; debe revocarse y rotarse |
| Otros servicios con las mismas credenciales | A comprobar (ver imprevisto 1 del apartado 6) |

### 2.3 Herramientas y método de detección

Se usa un **script sencillo en Python** (`monitor.py`) que se conecta a la BD con su dirección y credenciales y muestra en la consola la actividad de cada día, marcando los días que se salen de lo normal.

**Cómo funciona**

1. **Lee los datos de acceso** de un fichero `.env` que no se sube al repositorio, o de argumentos de línea de comandos.
2. **Se conecta y consulta** la tabla `registro_actividad` del laboratorio, donde cada fila guarda fecha, hora, usuario, IP y tipo de operación (SELECT, INSERT, UPDATE o DELETE).
3. **Agrupa por día**, contando las operaciones de cada tipo y las IP distintas.
4. **Imprime el listado** y marca los días anómalos.

**Regla de detección.** Un día se marca si el total de operaciones, o las de un tipo (sobre todo DELETE y UPDATE), supera en más de tres veces la media de los demás días. Es sencilla y fácil de explicar.

**Justificación del factor 3.** Un factor bajo (2) detecta más ataques pero marca días normales con picos legítimos, por ejemplo campañas de venta (falsos positivos). Uno alto (5) casi no da falsas alarmas pero puede dejar pasar ataques moderados o lentos (falsos negativos). El 3 es un equilibrio razonable. Se prueba con 2, 3 y 5:

| Factor | Días normales marcados por error | ¿Detecta el día del ataque? |
|---|---|---|
| 2 | 0 (solo se marca el 27/11, el del ataque) | Sí |
| 3 | 0 (solo se marca el 27/11, el del ataque) | Sí |
| 5 | 0 | Sí |

Con los datos del laboratorio los tres factores dan el mismo resultado: de 31 días analizados, solo se marca el 27/11. Es lógico, porque el ataque es enorme (el DELETE llega a unas 497 veces la media) y los días normales son muy regulares. Con el factor 5 el resultado se deduce de los anteriores: ningún día normal llegó a superar ni el umbral del factor 2, así que ninguno supera el del 5, y el día del ataque lo supera en el total (6,4 veces), en UPDATE (27,9) y en DELETE (496,9). La diferencia entre factores solo se vería con un día legítimo de actividad alta (por ejemplo, una campaña de ventas), que no se ha simulado en este trabajo.

**Salida real del laboratorio (últimas filas)**

```
FECHA        SELECT  INSERT  UPDATE  DELETE  IPs  ESTADO
2026-11-25      202      39      17       1    3  normal
2026-11-26      214      38      21       1    3  normal
2026-11-27      202      35     499     911    4  <<< ANOMALÍA
```

**Limitaciones**

- Solo ve lo que queda en la tabla de actividad: con el general log desactivado, las lecturas silenciosas (exfiltración) no se detectan.
- Un atacante lento, que reparta el borrado en varios días, puede quedar por debajo del umbral.
- Los datos son simulados.

### 2.4 Registros a consultar

| Registro | Qué aporta | Limitación en el caso |
|---|---|---|
| Binary log de MariaDB | Reconstrucción de INSERT, UPDATE y DELETE y recuperación a un punto en el tiempo | No contiene los SELECT. Si el atacante tuvo privilegios, pudo purgarlo |
| Log de errores | Intentos fallidos, caídas, errores de autenticación | Información parcial |
| Log de conexiones | Quién se conectó, desde qué IP y cuándo | Clave para identificar la IP del atacante |
| Firewall perimetral | Tráfico entrante y saliente | Registros básicos, sin contenido |
| Logs del proveedor cloud | Conexiones y cambios en reglas de red | Dependen de la retención contratada |
| Registros del sistema operativo | Procesos, usuarios, tareas programadas | Útiles para buscar puertas traseras |
| Tráfico de red (captura) | Volumen y destinos, posible exfiltración | Con TLS no se ve el contenido |

La ausencia del general log y de auditoría es una carencia en sí misma: por eso la exfiltración queda como duda.

### 2.5 OSINT de IP y dominios

Se consulta la IP desde la que se conectó el atacante (en el laboratorio, una IP ficticia, por ejemplo 203.0.113.45, rango reservado para documentación) en fuentes abiertas:

- **AbuseIPDB:** reputación y reportes previos de abuso.
- **VirusTotal:** detecciones por motores y relaciones con dominios o ficheros.
- **Shodan:** servicios expuestos, país y proveedor de alojamiento.

Los resultados se interpretan con cautela: una IP puede ser de una VPN o un proxy, así que sirve como indicio, no como identificación del autor. En este trabajo la IP es ficticia (un rango reservado para documentación), por lo que se describe el método pero no se hace la consulta.

### 2.6 Ficha de registro del incidente

| Campo | Valor |
|---|---|
| Identificador | INC-2026-001 |
| Fecha y hora de detección | 16/10/2026, 09:15 |
| Detectado por | Script de monitorización (`monitor.py`) |
| Tipo | Acceso no autorizado a BD con credenciales expuestas; borrado y modificación de datos |
| Gravedad | Grave |
| Dimensiones afectadas | Integridad, disponibilidad y, posiblemente, confidencialidad |
| Datos personales implicados | Sí (clientes y pedidos) |
| Sistemas afectados | BD MariaDB cloud, aplicación, cuenta de BD, repositorio |
| Vector de entrada | Credenciales publicadas en repositorio público |
| IP origen | 203.0.113.45 (ficticia) |
| Estado | En contención |
| Responsable | CISO |
| Notificación a AEPD | En valoración; plazo hasta el 19/10/2026, 09:15 |

### 2.7 Cómo se interpreta el listado del detector

Cada fila resume un día. Se lee de izquierda a derecha: fecha, número de operaciones de cada tipo, número de IP distintas y estado. Se compara cada día con la media de los demás días, no con un valor fijo, para que la regla se adapte al tamaño real del negocio.

**Ejemplo con los valores reales del laboratorio.** Con los 30 días normales, la media de DELETE es de 1,8 operaciones al día, la de UPDATE de 17,9 y la del total de 255,8. Con el factor 3, los umbrales son de unos 5 DELETE, 54 UPDATE y 767 operaciones en total. El día 27/11 registra 911 DELETE (unas 497 veces la media), 499 UPDATE (unas 28 veces) y 1.647 operaciones en total (unas 6,4 veces), por lo que se marca sin ninguna duda. El número de IP distintas sube de 3 a 4 y el script señala que 203.0.113.45 no aparece ningún otro día, lo que apunta a un origen nuevo.

**Qué hacer cuando un día se marca.**

1. Comprobar si hay una causa legítima: campaña de ventas, migración o tarea de mantenimiento planificada.
2. Mirar de qué IP y a qué hora se concentra la actividad: operaciones de madrugada desde una IP que no es la del servidor de la aplicación son una señal fuerte.
3. Contrastar con el binlog y los logs de conexión para confirmar el origen.
4. Si no hay explicación, declarar el incidente y abrir la ficha del apartado 2.6.

**Cómo leer los falsos positivos y negativos.** Un día normal marcado por error cuesta tiempo al equipo, pero un ataque no detectado cuesta datos. En un negocio con datos personales conviene un umbral que prefiera falsas alarmas a ataques perdidos, de ahí que se compare el factor 3 con el 2 y el 5.

### Práctica 2: entorno atacado y detección

Aquí monto el laboratorio, lanzo el ataque simulado y preparo los datos para que el detector lo encuentre. El laboratorio es una MariaDB 13.2 en Windows (dentro de una máquina virtual de VirtualBox) con el binlog activado. Las fechas de las capturas son las reales del laboratorio (26 y 27/11/2026 para el montaje y el ataque, y 02/12/2026 para la investigación y la recuperación); las de octubre de la historia son ficticias, y el análisis es el mismo.

**1. Base de datos de la tienda.** Creo `tienda_db` con dos tablas, `clientes` y `pedidos`, y las relleno con 200 clientes y 500 pedidos de prueba. El error `Table 'clientes' already exists` que se ve en la captura sale porque la tabla ya estaba creada de un intento anterior; no afecta al resultado.

![Creación de la BD de la tienda con 200 clientes y 500 pedidos](capturas/01_creacion_bbdd_tienda.png)

**2. Copia de seguridad antigua.** Hago la copia con `mariadb-dump`. La opción `--flush-logs` abre un binlog nuevo en ese momento, lo que facilita recuperar después. Será la copia «desactualizada» del caso: el 26/11/2026 a las 13:57, con 30.958 bytes.

```
mariadb-dump -u root -p --single-transaction --flush-logs tienda_db > backup_antiguo.sql
```

![Copia de seguridad creada en el escritorio](capturas/02_copia_seguridad.png)

**3. Ventas posteriores a la copia.** La tienda sigue funcionando: añado 40 pedidos nuevos, que no estarán en la copia, y el recuento sube a 540. Se ve también la lista de ficheros del binlog.

![40 pedidos nuevos, recuento de 540 y ficheros del binlog](capturas/03_ventas_post_copia.png)

**4. Momento justo antes del ataque.** Anoto el estado del binlog: el fichero `mariadb-bin.000003`, posición 345. Esa posición es el punto exacto al que habrá que volver al recuperar. La hora anotada (10:35:07) no es la del ataque, que se lanza más tarde, así que para recuperar usaré la posición, que es exacta.

![Posición del binlog justo antes del ataque](capturas/04_momento_antes_ataque.png)

**5. El ataque.** Desde el cliente `mysql` simulo al atacante: pone a 0 el total de 270 pedidos y borra 200 pedidos y 80 clientes.

```
UPDATE pedidos SET total = 0 WHERE id % 2 = 0;
DELETE FROM pedidos WHERE id <= 200;
DELETE FROM clientes WHERE id <= 80;
```

![Ejecución del ataque simulado](capturas/05_ataque_realizado.png)

**6. Daño causado.** Tras el ataque quedan 340 pedidos (de 540) y 120 clientes (de 200).

![Recuentos después del ataque](capturas/06_recuento_post_ataque.png)

**7. Registro de actividad para el detector.** MariaDB no guarda por defecto las consultas SELECT, así que creo la tabla `registro_actividad`, que simula una auditoría: unos 30 días de actividad normal desde las IP del servidor de la aplicación (10.0.0.x) y, el último día, la actividad del ataque desde la IP ficticia 203.0.113.45 y de madrugada. Esta consulta resume la actividad de cada día. Un día normal ronda los 200 SELECT, 35 INSERT, 20 UPDATE, 1 o 2 DELETE y 3 IP. El día del ataque (27/11) aparecen 499 UPDATE, 911 DELETE y 4 IP distintas.

![Actividad por día: el último día se sale de lo normal](capturas/07_registro_actividad.png)

**8. Ejecución de `monitor.py`.** Creo una carpeta con el script y un fichero `.env` con los datos de acceso (que no se sube al repositorio, solo un `.env.example` sin valores), instalo la librería de conexión con `python -m pip install pymysql` y lo ejecuto con el factor por defecto, 3:

```
python monitor.py
```

El script analiza 31 días y marca uno solo, el 27/11/2026. Indica por qué: el total de operaciones es unas 6,4 veces la media de los demás días, los UPDATE unas 27,9 veces y los DELETE unas 496,9 veces, y señala que la IP 203.0.113.45 no aparece ningún otro día.

![Ejecución de monitor.py con factor 3: el día 27/11 se marca como anomalía](capturas/08_monitor_factor3.png)

Repito con los factores 2 y 5 para comparar:

```
python monitor.py --factor 2
python monitor.py --factor 5
```

![Ejecución de monitor.py con factor 2: solo se marca el 27/11](capturas/09_monitor_factor2.png)

![Ejecución de monitor.py con factor 5 (captura pendiente de subir)](capturas/10_monitor_factor5.png)

<details>
<summary>Código de monitor.py</summary>

```python
#!/usr/bin/env python3
"""monitor.py - Detector de días anómalos en la actividad de la base de datos.

Se conecta a MariaDB, lee la tabla registro_actividad, cuenta por día las operaciones de cada tipo
(SELECT, INSERT, UPDATE, DELETE) y las IP distintas, y marca los días que se salen de lo normal.

Regla: un día se marca si el total de operaciones, o las de un tipo, supera en más de FACTOR veces
la media de los demás días (por defecto 3).

Los datos de acceso se leen, por este orden, de: argumentos, fichero .env, variables de entorno.
Uso:  python monitor.py [--factor 3] [--host H] [--port P] [--user U] [--password X] [--db D] [--env RUTA]
"""
import argparse
import getpass
import os
import sys

TIPOS = ["SELECT", "INSERT", "UPDATE", "DELETE"]


def leer_env(ruta):
    """Lee un fichero .env sencillo (CLAVE=valor). Si no existe, devuelve un diccionario vacío."""
    datos = {}
    if ruta and os.path.isfile(ruta):
        with open(ruta, encoding="utf-8") as f:
            for linea in f:
                linea = linea.strip()
                if linea and not linea.startswith("#") and "=" in linea:
                    clave, valor = linea.split("=", 1)
                    datos[clave.strip()] = valor.strip().strip('"').strip("'")
    return datos


def analizar(dias, factor):
    """dias: lista de {'fecha', 'SELECT', 'INSERT', 'UPDATE', 'DELETE', 'ips': set}.
    Devuelve {fecha: [(métrica, valor, media_resto, veces)]} solo para los días marcados."""
    for d in dias:
        d["total"] = sum(d[t] for t in TIPOS)
    marcados = {}
    for i, d in enumerate(dias):
        otros = dias[:i] + dias[i + 1:]
        motivos = []
        for metrica in ["total"] + TIPOS:
            media = sum(o[metrica] for o in otros) / len(otros)
            base = max(media, 1)  # evita umbrales de cero cuando un tipo casi no aparece
            if d[metrica] > factor * base:
                motivos.append((metrica, d[metrica], media, d[metrica] / base))
        if motivos:
            marcados[d["fecha"]] = motivos
    return marcados


def conectar(cfg):
    try:
        import pymysql
    except ImportError:
        sys.exit("Falta la librería PyMySQL. Instálala con:  python -m pip install pymysql")
    try:
        return pymysql.connect(host=cfg["host"], port=int(cfg["port"]), user=cfg["user"],
                               password=cfg["password"], database=cfg["db"], connect_timeout=5)
    except pymysql.err.OperationalError as e:
        sys.exit(f"No se puede conectar a la base de datos ({cfg['host']}:{cfg['port']}): {e}\n"
                 "Comprueba que el servicio MariaDB está en marcha y que el usuario y la contraseña son correctos.")


def leer_actividad(conn):
    cur = conn.cursor()
    try:
        cur.execute("SELECT fecha, " + ", ".join(f"SUM(operacion='{t}')" for t in TIPOS) +
                    " FROM registro_actividad GROUP BY fecha ORDER BY fecha")
        dias = [{"fecha": str(f), **{t: int(v or 0) for t, v in zip(TIPOS, fila)}, "ips": set()}
                for f, *fila in cur.fetchall()]
        por_fecha = {d["fecha"]: d for d in dias}
        cur.execute("SELECT fecha, ip FROM registro_actividad GROUP BY fecha, ip")
        for f, ip in cur.fetchall():
            por_fecha[str(f)]["ips"].add(ip)
    except Exception as e:
        sys.exit(f"No se pudo leer la tabla registro_actividad: {e}")
    return dias


def mostrar(dias, marcados, factor):
    print(f"{'FECHA':<12}{'SELECT':>7}{'INSERT':>8}{'UPDATE':>8}{'DELETE':>8}{'IPs':>5}  ESTADO")
    for d in dias:
        estado = "<<< ANOMALÍA" if d["fecha"] in marcados else "normal"
        print(f"{d['fecha']:<12}{d['SELECT']:>7}{d['INSERT']:>8}{d['UPDATE']:>8}{d['DELETE']:>8}{len(d['ips']):>5}  {estado}")
    print(f"\nFactor: {factor:g} · Días analizados: {len(dias)} · Días marcados: {len(marcados)}")
    for d in dias:
        if d["fecha"] not in marcados:
            continue
        print(f"\nDía {d['fecha']}:")
        for metrica, valor, media, veces in marcados[d["fecha"]]:
            print(f"  - {metrica}: {valor} (media de los demás días: {media:.1f}, unas {veces:.1f} veces)")
        otras = set().union(*(o["ips"] for o in dias if o is not d))
        nuevas = sorted(d["ips"] - otras)
        if nuevas:
            print(f"  - IP que no aparecen en ningún otro día: {', '.join(nuevas)}")


def main():
    ap = argparse.ArgumentParser(description="Detector de días anómalos en la actividad de la BD")
    ap.add_argument("--factor", type=float, default=3.0, help="veces la media a partir de las cuales se marca (3)")
    ap.add_argument("--host"), ap.add_argument("--port"), ap.add_argument("--user")
    ap.add_argument("--password"), ap.add_argument("--db")
    ap.add_argument("--env", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env"))
    a = ap.parse_args()

    env = leer_env(a.env)
    def dato(arg, clave, defecto=None):
        return arg or env.get(clave) or os.environ.get(clave) or defecto
    cfg = {"host": dato(a.host, "DB_HOST", "127.0.0.1"), "port": dato(a.port, "DB_PORT", "3306"),
           "user": dato(a.user, "DB_USER", "root"), "password": dato(a.password, "DB_PASSWORD"),
           "db": dato(a.db, "DB_NAME", "tienda_db")}
    if cfg["password"] is None:
        cfg["password"] = getpass.getpass(f"Contraseña de {cfg['user']}: ")

    conn = conectar(cfg)
    dias = leer_actividad(conn)
    conn.close()
    if len(dias) < 3:
        sys.exit("Hacen falta al menos 3 días de actividad para poder comparar.")
    marcados = analizar(dias, a.factor)
    mostrar(dias, marcados, a.factor)
    sys.exit(1 if marcados else 0)


if __name__ == "__main__":
    main()
```

</details>

**Qué ha pasado:** el detector compara cada día con la media de los demás y marca el 27/11 porque los DELETE y los UPDATE se disparan respecto a lo habitual y aparece una IP que no se había visto antes. Es exactamente el patrón del ataque simulado. Con los tres factores el resultado es el mismo, sin falsos positivos, porque los datos simulados son muy regulares y el ataque es muy grande. El detector solo ve lo que queda en la tabla `registro_actividad`: no habría detectado lecturas silenciosas ni un borrado repartido en muchos días.


## 3. Investigación y análisis (20 %)

### 3.1 Evidencias y preservación de su integridad

Se recogen primero las evidencias más volátiles o más fáciles de perder, y se trabaja siempre sobre copias, nunca sobre los originales.

| Orden | Evidencia | Origen | Por qué en ese orden |
|---|---|---|---|
| 1 | Conexiones activas y lista de procesos de la BD (`SHOW PROCESSLIST`) | Servidor MariaDB | Desaparece al cerrar sesiones o reiniciar |
| 2 | Logs del proveedor cloud y del firewall | Consola cloud y firewall | Tienen retención limitada y pueden rotar |
| 3 | Binary logs (`binlog.*`) | Servidor MariaDB | El atacante con privilegios podría purgarlos; hay que copiarlos antes de actuar |
| 4 | Log de errores y de conexiones | Servidor MariaDB | Identifican IP y horas de acceso |
| 5 | Historial del repositorio (clon completo con `git clone --mirror`) | GitHub | Puede reescribirse al limpiar el historial, así que se preserva antes |
| 6 | Copias de seguridad existentes | Almacenamiento de copias | Base de la restauración |
| 7 | Captura de tráfico de red | Equipo de análisis | Complementa la reconstrucción |

**Protección de la integridad**

- Se calcula el **SHA-256** de cada evidencia en el momento de recogerla y se guarda en un fichero aparte.
- Se trabaja sobre copias de solo lectura y los originales quedan custodiados.
- Se anota quién, cuándo, cómo y dónde se obtuvo cada pieza.
- Se usa una referencia horaria única (UTC o la hora local indicada) en todos los registros.

### 3.2 Análisis del commit con la contraseña

Este análisis equivale al del correo o del archivo malicioso en un incidente de otro tipo: es el origen del problema. Busca responder a tres preguntas: qué se subió, cuándo y durante cuánto tiempo estuvo expuesto.

1. **Localizar el commit.** Con `git log -S"DB_PASSWORD" --all --format="%h %an %ad %s" --date=iso` se listan los commits en los que aparece o desaparece esa cadena. Resultado esperado en el caso: commit del 05/10/2026, 18:40.
2. **Ver el contenido.** `git show <hash>` muestra el fichero con host, usuario y contraseña.
3. **Calcular la exposición.** Desde el 05/10/2026, 18:40 (subida) hasta la retirada del acceso público el 16/10/2026 (contención): unos 11 días. Se comprueba también si hubo forks o clones, que prolongan la exposición aunque se borre el original.
4. **Identificar el origen.** Autor del commit y rama, para entender el fallo de proceso (sin señalar culpables: el objetivo es corregir el sistema).
5. **Comprobar el alcance.** Se ejecuta gitleaks o trufflehog sobre todo el historial por si hay más secretos.

Conclusión: la contraseña debe considerarse comprometida desde el momento de la subida, con independencia de cuándo se usara.

### 3.3 Análisis de conexiones sospechosas y del binlog

**Conexiones.** Se cruzan el log de conexiones de MariaDB, el firewall y los logs del proveedor cloud para localizar accesos con el usuario de la aplicación desde IP que no son las del servidor de la app. En el caso: conexión a las 02:47 del 16/10/2026 desde 203.0.113.45 (IP ficticia), fuera del patrón habitual.

**Binlog.** Se acota el intervalo marcado por el detector y se vuelcan los eventos a un fichero de evidencia:

```
mysqlbinlog --start-datetime="2026-10-16 02:30:00" --stop-datetime="2026-10-16 04:30:00" --base64-output=decode-rows -vv binlog.000012 > evidencias/binlog_extracto.sql
```

Del extracto se obtiene: tablas afectadas, número de filas modificadas y borradas, usuario y momento de cada operación, y las posiciones de inicio y fin del ataque (necesarias para la recuperación del apartado 4.4).

**Limitaciones que se deben señalar**

- El binlog no recoge los SELECT: no puede demostrar ni descartar la exfiltración.
- Con privilegios amplios, el atacante podría haber ejecutado `PURGE BINARY LOGS` o desactivado el registro. Se comprueban huecos en la numeración y en las fechas de los ficheros. La buena práctica es enviar los logs a un sistema externo.
- Un volumen alto de datos salientes en la captura de red o en los logs cloud sería un indicio de exfiltración, pero con TLS no se ve el contenido.

### 3.4 Cadena de custodia

| N.º | Evidencia | Recogida por | Fecha y hora | Origen | SHA-256 | Almacenamiento | Traspasos |
|---|---|---|---|---|---|---|---|
| E-01 | `mariadb-bin.000003` (contiene el ataque) | DBA | 02/12/2026, hacia las 21:08 | Carpeta de datos de MariaDB | Ver `sha256_evidencias.txt` (captura 15) | Carpeta `evidencias/`, copia | DBA → CISO |
| E-02 | `extracto_ataque.sql` | DBA | 02/12/2026, 21:19 | Derivado de E-01 con `mariadb-binlog` | Ver `sha256_evidencias.txt` | `evidencias/` | CISO |
| E-03 | `mariadb-bin.000002` (ventas posteriores a la copia) | DBA | 02/12/2026, hacia las 21:08 | Carpeta de datos de MariaDB | Ver `sha256_evidencias.txt` | `evidencias/` | CISO |
| E-04 | `backup_antiguo.sql` (copia de seguridad) | DBA | 02/12/2026, hacia las 21:08 | Escritorio del servidor | Ver `sha256_evidencias.txt` | `evidencias/` | CISO |
| E-05 | `mariadb-bin.000001`, `000004`, `000005` y los índices `.idx` | DBA | 02/12/2026, hacia las 21:08 | Carpeta de datos de MariaDB | Ver `sha256_evidencias.txt` | `evidencias/` | CISO |

Los SHA-256 completos de los 12 ficheros están en la captura 15 y en el fichero `sha256_evidencias.txt`, calculado el 02/12/2026 a las 21:23. En un caso real se añadirían también los logs del proveedor cloud, los del firewall y la captura de tráfico, que en el laboratorio no existen.

### 3.5 SHA-256 de un archivo y su utilidad

SHA-256 es una función hash que produce un resumen de 256 bits. Cualquier cambio, aunque sea de un bit, genera un hash completamente distinto, y no se puede reconstruir el fichero a partir del hash. Por eso sirve para:

- **Demostrar integridad:** si el hash recalculado coincide con el registrado, la evidencia no se ha alterado.
- **Sustentar la cadena de custodia** y su validez ante terceros.
- **Verificar copias de seguridad** y descargas.

En Windows: `Get-FileHash -Algorithm SHA256 .\evidencias\binlog_extracto.sql`.

### 3.6 Línea temporal reconstruida

Con las evidencias anteriores se reconstruye la secuencia completa. Las horas son ficticias y se ajustarán a las reales del laboratorio.

| Fecha y hora | Hecho | Fuente |
|---|---|---|
| 05/10/2026, 18:40 | Se sube al repositorio público el fichero con host, usuario y contraseña | `git log` y `git show` |
| Del 05/10 al 16/10/2026 | Ventana de exposición de unos 11 días | Historial de Git y visibilidad del repositorio |
| 16/10/2026, 02:47 | Primera conexión desde 203.0.113.45 con el usuario de la aplicación | Log de conexiones y logs del proveedor cloud |
| 16/10/2026, 02:47 a 04:20 | Ráfaga de UPDATE y DELETE sobre pedidos y clientes | Binlog |
| 16/10/2026, 04:20 | Última operación del atacante y cierre de la sesión | Binlog y log de conexiones |
| 16/10/2026, 09:15 | El script de monitorización marca el día como anómalo | `monitor.py` |
| 16/10/2026, 09:40 | Se constituye el equipo y comienza la contención | Ficha del incidente |

De la tabla se desprende que el atacante estuvo conectado 1 hora y 33 minutos, y que pasaron 6 horas y 28 minutos entre su primera conexión y la detección. Entre su salida y la detección hubo casi 5 horas en las que nadie sabía que los datos estaban alterados.

### Práctica 3: evidencias y análisis del binlog

Aquí investigo el ataque ya ocurrido a partir de lo que dejó en el binlog. La investigación se hace el 02/12/2026; el ataque se ejecutó el 27/11/2026.

**1. Recoger las evidencias.** Cierro el binlog actual para que el fichero con el ataque quede completo, creo una carpeta `evidencias` y copio en ella los binlogs y la copia de seguridad. Se trabaja siempre sobre copias, nunca sobre los originales.

```
FLUSH LOGS;
```
```
mkdir evidencias
copy "C:\Program Files\MariaDB 13.2\data\mariadb-bin.00000*" evidencias\
copy backup_antiguo.sql evidencias\
```

Se copian 10 ficheros (cinco binlogs, del 000001 al 000005, cada uno con su índice `.idx`) y la copia de seguridad. Hay cinco binlogs porque cada `FLUSH LOGS` y cada reinicio del servidor abren uno nuevo; el ataque está en el 000003.

![Carpeta evidencias con los binlogs y la copia de seguridad](capturas/11_evidencias_copiadas.png)

**2. Localizar el ataque en el binlog.** Parto de la posición 345, la que se anotó justo antes del ataque, y listo los eventos:

```
SHOW BINLOG EVENTS IN 'mariadb-bin.000003' FROM 345 LIMIT 30;
```

Las tres primeras transacciones son el ataque, consecutivas y cada una con su GTID y su `COMMIT`. A partir de la posición 17454 ya es la creación de la tabla `registro_actividad`, que es preparación del laboratorio.

| Posiciones | Operación | GTID |
|---|---|---|
| 345 a 10301 | `UPDATE pedidos SET total = 0 WHERE id % 2 = 0` | 0-1-7 |
| 10301 a 14126 | `DELETE FROM pedidos WHERE id <= 200` | 0-1-8 |
| 14126 a 17454 | `DELETE FROM clientes WHERE id <= 80` | 0-1-9 |

![Eventos del binlog: el UPDATE y los dos DELETE](capturas/12_binlog_eventos_ataque.png)

**3. Extraer lo que hizo el atacante.** Vuelco a un fichero de evidencia los eventos entre el inicio y el final del ataque (posiciones 345 y 17454):

```
mariadb-binlog --base64-output=decode-rows -vv --start-position=345 --stop-position=17454 "C:\Program Files\MariaDB 13.2\data\mariadb-bin.000003" > evidencias\extracto_ataque.sql
```

El fichero resultante ocupa 226.102 bytes.

![Extracción del ataque con mariadb-binlog](capturas/13_extracto_ataque.png)

**4. Contar las filas afectadas.** Cuento en el extracto las filas modificadas y borradas de cada tabla:

```
findstr /C:"### UPDATE `tienda_db`.`pedidos`" evidencias\extracto_ataque.sql | find /c /v ""
findstr /C:"### DELETE FROM `tienda_db`.`pedidos`" evidencias\extracto_ataque.sql | find /c /v ""
findstr /C:"### DELETE FROM `tienda_db`.`clientes`" evidencias\extracto_ataque.sql | find /c /v ""
```

Salen 270, 200 y 80, las mismas cifras que dieron los comandos del ataque.

![Filas afectadas según el binlog: 270, 200 y 80](capturas/14_recuento_filas_ataque.png)

**5. Calcular el SHA-256 de las evidencias.** Calculo el hash de todos los ficheros de la carpeta, incluido el extracto, y lo guardo en un fichero:

```
Get-FileHash -Algorithm SHA256 .\evidencias\* | Format-List > sha256_evidencias.txt
```

![SHA-256 de las evidencias](capturas/15_sha256_evidencias.png)

**Cronología real del laboratorio**

| Fecha y hora | Hecho |
|---|---|
| 26/11/2026, 13:57 | Copia de seguridad (`backup_antiguo.sql`) |
| 26/11/2026, 14:01 | Se añaden 40 pedidos: 540 en total |
| 27/11/2026, hacia las 12:18 | Ataque: un UPDATE y dos DELETE (binlog 000003, posiciones 345 a 17454) |
| 27/11/2026, 12:18 | Tras el ataque quedan 340 pedidos y 120 clientes |
| 02/12/2026, 21:09 | Evidencias copiadas |
| 02/12/2026, 21:19 | Extracto del ataque generado |
| 02/12/2026, 21:23 | SHA-256 calculado |

**Qué ha pasado:** el binlog permite reconstruir con exactitud qué se cambió: una transacción de UPDATE y dos de DELETE seguidas, sin ninguna otra actividad entre ellas, con 270, 200 y 80 filas afectadas, que coinciden con lo ejecutado. También da las posiciones exactas (345 y 17454) que se usan después para recuperar. Lo que no dice es quién lo hizo ni desde qué IP: eso se tendría que sacar de los logs de conexiones y del proveedor cloud. El SHA-256 de cada fichero queda registrado para poder demostrar más adelante que las evidencias no se han alterado.


## 4. Respuesta y recuperación (20 %)

### 4.0 Orden de actuación

El orden importa. Si se restaura antes de preservar, se destruyen pruebas; si se rotan credenciales sin cerrar la red, el atacante puede seguir dentro por otras vías. Secuencia adoptada:

1. Contener (aislar la BD y cortar el acceso).
2. Preservar evidencias (apartado 3).
3. Rotar y revocar credenciales.
4. Erradicar (puertas traseras, historial de Git).
5. Restaurar y reconciliar.
6. Verificar y vigilar.
7. Aplicar medidas preventivas y cerrar el incidente.

### 4.1 Aislamiento de la BD y bloqueo de IP

- Restringir el acceso de red con una **lista de IP permitidas** (solo el servidor de la aplicación y la red de administración).
- Bloquear la IP atacante en el firewall y en las reglas del proveedor cloud, sabiendo que es solo una medida complementaria: el atacante puede cambiar de IP.
- Cerrar el endpoint público o ponerlo detrás de una red privada o VPN.
- Revocar el acceso de la cuenta comprometida y cerrar las sesiones abiertas (`KILL` de conexiones).
- Poner la aplicación en modo mantenimiento si es necesario para evitar más escrituras sobre datos dañados.

### 4.2 Revocación y rotación de credenciales

- Cambiar la contraseña del usuario de la BD y, mejor, crear un usuario nuevo con permisos mínimos (sin `DROP`, `ALTER`, `GRANT`, `FILE` ni `SUPER`) y eliminar el anterior.
- Rotar también el resto de secretos que pudieran estar en el repositorio o compartir credenciales (otros servidores, claves de API, tokens).
- Mover los nuevos secretos a variables de entorno o a un gestor de secretos, y nunca volver a escribirlos en el código.
- Forzar el cierre de sesiones de la aplicación y, si hubo posible lectura de datos, valorar el restablecimiento de contraseñas de los clientes.

### 4.3 Eliminación de la amenaza

- **Puertas traseras.** Revisar usuarios de BD (`SELECT user, host FROM mysql.user`), permisos concedidos, eventos programados (`SHOW EVENTS`), disparadores, procedimientos almacenados y funciones definidas por el usuario. Revisar tareas programadas, cuentas y claves SSH en el servidor.
- **Cuentas ocultas.** Eliminar usuarios no reconocidos y comparar con un inventario de cuentas legítimas.
- **Limpieza del historial de Git.** Reescribir el historial con `git filter-repo` (o BFG) para eliminar el fichero, forzar el push y pedir a GitHub que limpie las cachés. Aun así, la contraseña se da por comprometida para siempre, porque pueden existir forks, clones y copias: lo que realmente cierra el problema es la rotación.
- **Revisión del código** para eliminar otros secretos y añadir gitleaks al CI y como hook.

### 4.4 Recuperación: copia antigua más binlog

La copia de seguridad está desactualizada, así que se aplica una **recuperación a un punto en el tiempo** (point-in-time recovery):

1. Restaurar la copia completa en un servidor limpio (nunca sobre el original, que es evidencia).
2. Reaplicar el binlog desde el instante de la copia hasta justo antes de la primera operación maliciosa (02:47 del 16/10/2026), usando posición o fecha de parada:

```
mysqlbinlog --start-position=<fin_de_la_copia> --stop-datetime="2026-10-16 02:46:59" binlog.000011 binlog.000012 | mysql -u admin -p
```

3. Verificar la integridad (recuento de filas por tabla, claves foráneas, pedidos huérfanos).
4. **Reconciliar los pedidos** realizados entre las 02:47 y la contención (09:40), que no estarán en la BD restaurada: se recuperan del extracto del binlog (descartando las operaciones del atacante), de los correos de confirmación, de la pasarela de pago y del log de la aplicación.
5. Poner la aplicación en producción con las credenciales nuevas y vigilancia reforzada.

Limitación: si el atacante purgó el binlog, la recuperación llega solo hasta la copia, y los datos posteriores deben reconstruirse a mano.

### 4.5 Medidas para evitar nuevos incidentes

| Medida | Efecto |
|---|---|
| Gestor de secretos y `.env` fuera de Git | Elimina la causa raíz |
| gitleaks en hook pre-commit y en CI | Bloquea secretos antes de que lleguen al repositorio |
| Agente de seguridad propio (extensión de Chrome con Ollama) | Revisa el código antes de subirlo y marca las credenciales escritas en él |
| Repositorios privados y protección de ramas | Reduce la exposición y obliga a revisión |
| Usuario de BD con mínimo privilegio | Limita el daño si se filtra |
| BD en red privada, lista de IP y TLS | El endpoint ya no es alcanzable desde internet |
| MFA y cuentas separadas para administración | Evita el uso de una sola credencial para todo |
| Auditoría activada (`server_audit` o general log) y logs enviados fuera | Permite saber si hubo lecturas y evita que el atacante borre rastros |
| Copias automáticas, cifradas y con prueba de restauración periódica | Garantiza una recuperación rápida y completa |
| Alertas automáticas del monitor (no solo revisión manual) | Reduce el tiempo de detección |
| Formación y simulacros | Cambia el comportamiento del equipo |

#### Herramienta desarrollada: agente de seguridad con Ollama

Para atacar la causa raíz del incidente (un secreto escrito en el código que nadie vio antes de subirlo) he desarrollado una herramienta propia que revisa el código antes de que llegue al repositorio. Es una extensión de Chrome que funciona en local con Ollama: el código no sale del equipo.

**Repositorio:** [ENLACE AL REPOSITORIO]

**Cómo funciona.** Se arrastran ficheros o carpetas a la extensión y se aplican dos capas:

1. **Reglas fijas.** Un escáner busca contraseñas, claves de API, tokens, URLs con usuario y contraseña y claves privadas. No depende de la IA, y no marca lo que está bien hecho (por ejemplo, valores leídos con `os.environ` o valores de ejemplo como `changeme`). También avisa si hay un `.env` que no está en el `.gitignore`.
2. **IA opcional con Ollama.** Un modelo local revisa otros fallos: inyección SQL o de comandos, hashes débiles como md5, `eval` o `pickle`. Los secretos encontrados por las reglas se sustituyen por `<SECRETO_OCULTO>` antes de enviar nada al modelo.

El resultado es un informe ordenado por gravedad, con la línea afectada, la explicación y qué hacer, que se puede descargar en Markdown. Hay además una versión de línea de comandos y un hook pre-commit que bloquea el commit si encuentra credenciales, de modo que el control no depende de que alguien se acuerde de pasarlo.

**Qué habría cambiado en el caso.** El fichero que subió el desarrollador el 05/10/2026 tenía escritos el host, el usuario y la contraseña de la BD. El agente lo habría marcado como crítico, con la línea exacta, antes del commit, y el secreto no habría llegado al repositorio público. Convierte la norma «ningún secreto en el código» del apartado 1.2 en un control técnico y no solo en una regla escrita.

**Prueba.** Se ha probado con un fichero con fallos a propósito y valores inventados (`prueba_tienda.py`), que contiene 8 secretos escritos en el código, 3 casos bien hechos que no deben marcarse y 5 fallos que debe encontrar la IA. Las reglas deben marcar los 8 secretos como críticos y no marcar los 3 casos correctos.

![Extensión analizando prueba_tienda.py (captura pendiente de subir)](capturas/21_extension_agente.png)

**Limitaciones.** Es una capa más y no sustituye a otras: no reemplaza la revisión de código ni la rotación de credenciales. Las reglas buscan patrones, así que pueden escaparse secretos con nombres poco reveladores, y los modelos pequeños de Ollama pueden dar falsos positivos, por lo que lo más fiable son los hallazgos marcados como «reglas». Un secreto que ya se ha subido a Git sigue en el historial, y en ese caso lo que resuelve el problema es rotar la credencial.

### 4.6 Ciberresiliencia

| Principio | Aplicación al caso |
|---|---|
| **Anticipación** | Inventario de secretos, escáner en el CI, análisis de riesgos, simulacros. Habría detectado el secreto antes de publicarse |
| **Resistencia** | Mínimo privilegio, red privada, lista de IP, TLS y MFA. Habrían impedido o limitado el acceso con la credencial filtrada |
| **Recuperación** | Copias frescas y probadas, binlog para recuperación a un punto en el tiempo, procedimiento de restauración documentado. Reducen el tiempo y la pérdida de datos |
| **Evolución** | Lecciones aprendidas, cambios de proceso y normas, métricas y revisión periódica para no repetir el fallo |

### 4.7 Indicadores y criterios de cierre

**Tiempos de la respuesta.** Medirlos permite comparar este incidente con futuros y justificar las inversiones.

| Indicador | Valor en el caso | Lectura |
|---|---|---|
| Exposición previa del secreto | Unos 11 días | Tiempo que la credencial estuvo al alcance de cualquiera |
| Tiempo de permanencia del atacante | 1 h 33 min | Duración del acceso hasta su desconexión |
| Tiempo hasta la detección (MTTD) | 6 h 28 min | Desde la primera conexión hasta que el monitor lo marca |
| Tiempo hasta la contención (MTTC) | 25 min | Desde la detección hasta aislar la BD |
| Tiempo de recuperación (MTTR) | Unos 4 minutos en el laboratorio (de las 21:27 a las 21:30) | Desde apartar la BD dañada hasta tener la restaurada y verificada. En la realidad sería más largo por la reconciliación de pedidos |

El dato que más margen de mejora ofrece es el tiempo hasta la detección: una alerta automática y en tiempo real sobre picos de DELETE habría reducido las 6 horas a pocos minutos.

**Criterios para cerrar el incidente.** Solo se cierra cuando se cumplen todos los puntos:

- La BD no es accesible desde internet y solo admite las IP autorizadas.
- Todas las credenciales afectadas están rotadas y las antiguas revocadas.
- No quedan usuarios, eventos, disparadores ni tareas desconocidas.
- El historial del repositorio está limpio y gitleaks no detecta secretos.
- Los datos están restaurados y verificados, y los pedidos reconciliados.
- La notificación a la AEPD está presentada y documentada, y la decisión sobre los afectados registrada.
- Se ha hecho una revisión posterior con el equipo y las acciones de mejora tienen responsable y fecha.

### Práctica 4: restauración en el laboratorio

Aquí recupero la base de datos después del ataque. La recuperación se hace el 02/12/2026. La idea es no tocar la prueba: primero aparto la base de datos dañada, después restauro la copia antigua y por último reaplico el binlog hasta justo antes del ataque.

**1. Apartar la base de datos dañada.** Creo una base de datos nueva y muevo a ella las tablas atacadas, para conservarlas como evidencia:

```
CREATE DATABASE tienda_atacada;
RENAME TABLE tienda_db.clientes TO tienda_atacada.clientes;
RENAME TABLE tienda_db.pedidos TO tienda_atacada.pedidos;
RENAME TABLE tienda_db.registro_actividad TO tienda_atacada.registro_actividad;
```

Compruebo el estado: quedan 340 pedidos y, de ellos, 170 con el total puesto a cero por el atacante.

![BD atacada apartada: 340 pedidos, 170 con el total a cero](capturas/16_base_atacada_preservada.png)

**2. Restaurar la copia antigua.** Cargo `backup_antiguo.sql` en `tienda_db`:

```
mariadb -u root -p tienda_db < backup_antiguo.sql
```

![Restauración de la copia antigua](capturas/17_restaurar_copia_comando.png)

Tras restaurar hay 500 pedidos y 200 clientes: la copia está desactualizada y no tiene los 40 pedidos posteriores.

![Recuentos tras restaurar la copia: 500 pedidos y 200 clientes](capturas/18_copia_restaurada_recuentos.png)

**3. Reaplicar el binlog hasta justo antes del ataque.** Aplico entero el binlog 000002, que contiene los 40 pedidos, y el 000003 solo hasta la posición 345, donde empieza el ataque:

```
mariadb-binlog --disable-log-bin --stop-position=345 "C:\Program Files\MariaDB 13.2\data\mariadb-bin.000002" "C:\Program Files\MariaDB 13.2\data\mariadb-bin.000003" | mariadb -u root -p
```

La opción `--disable-log-bin` evita que lo que se reaplica se vuelva a registrar en el binlog. El comando termina sin errores.

![Reaplicación del binlog hasta la posición 345](capturas/19_binlog_reaplicado.png)

**4. Comprobar el resultado.**

![Recuentos finales: 540 pedidos, 200 clientes y 0 pedidos con total cero](capturas/20_comparacion_final.png)

| Momento | Pedidos | Clientes | Pedidos con total = 0 |
|---|---|---|---|
| Antes del ataque | 540 | 200 | 0 |
| Tras el ataque | 340 | 120 | 170 |
| Tras restaurar la copia | 500 | 200 | 0 |
| Tras reaplicar el binlog | 540 | 200 | 0 |

**Qué ha pasado:** la base de datos vuelve exactamente al estado anterior al ataque: se recuperan los 40 pedidos que la copia no tenía y desaparecen los efectos del UPDATE y de los dos DELETE. Fue posible porque el binlog estaba activado y se conocía la posición exacta del inicio del ataque. La recuperación completa llevó unos 4 minutos, de las 21:27 a las 21:30. Una limitación del laboratorio es que no hay pedidos reales realizados después del ataque; en un caso real habría que reconciliar los pedidos entre el ataque y la contención con los correos de confirmación, la pasarela de pago y el log de la aplicación.


## 5. Notificación y organismos de respuesta (15 %)

### 5.1 Modelo de comunicación interna

La información sobre el incidente se limita a quien necesita conocerla, y toda comunicación queda registrada en la ficha INC-2026-001.

| Qué | Quién comunica | A quién | Cuándo | Canal |
|---|---|---|---|---|
| Alerta inicial del monitor | Sistema o DBA | CISO | Inmediato | Llamada y correo corporativo |
| Constitución del equipo de respuesta | CISO | DBA, desarrollo, legal/DPO, dirección | En menos de 30 minutos | Reunión y canal privado de incidentes |
| Informe de situación | CISO | Dirección y legal/DPO | Cada 2 horas durante la contención y después a diario | Correo cifrado o reunión breve |
| Comunicación al personal | Dirección con apoyo del CISO | Plantilla de 60 personas | Tras la contención | Correo corporativo, sin detalles técnicos |
| Atención a clientes y prensa | Portavoz designado por dirección | Clientes y medios | Solo con aprobación de legal/DPO | Texto previamente aprobado |

Reglas: un único portavoz externo, no usar el correo o los sistemas posiblemente comprometidos para coordinar la respuesta (se usa un canal alternativo), y no especular: solo se comunica lo comprobado, indicando qué está pendiente de confirmar.

### 5.2 Notificación a la AEPD y a los afectados

**Marco legal**

- **Art. 33 RGPD:** el responsable debe notificar la brecha a la autoridad de control (AEPD) sin dilación indebida y, si es posible, en un máximo de **72 horas** desde que tuvo constancia de ella, salvo que sea improbable que suponga un riesgo para los derechos y libertades de las personas. Si no se dispone de toda la información, se puede notificar por fases. Toda brecha debe documentarse, se notifique o no.
- **Art. 34 RGPD:** si es probable que la brecha entrañe un **alto riesgo**, hay que comunicarla también a los afectados, en lenguaje claro.

**Cómputo del plazo.** Las 72 horas empiezan cuando la empresa tiene constancia razonable de la brecha, es decir, en la detección del 16/10/2026 a las 09:15, no cuando se subió el commit. El límite es el 19/10/2026 a las 09:15.

**Supuestos adicionales para valorar el riesgo.** La tienda guarda nombre, dirección, correo, teléfono e historial de pedidos; las contraseñas de clientes están almacenadas con hash y sal; los pagos se gestionan en una pasarela externa, de modo que la BD no contiene datos de tarjeta.

**Decisión sobre la AEPD: se notifica.**

- La brecha de integridad y disponibilidad es confirmada, con acceso no autorizado a datos personales.
- No se puede descartar la exfiltración (sin auditoría de lecturas), y ante la duda el criterio prudente es notificar. No notificar exige poder demostrar que el riesgo es improbable, y aquí no se puede.
- Se presenta una primera notificación dentro del plazo, con la información disponible (naturaleza de la brecha, categorías y número aproximado de afectados, consecuencias probables, medidas adoptadas) y se amplía después por fases a medida que avance la investigación.

**Decisión sobre los afectados (art. 34): comunicación preparada, condicionada a la confirmación de lectura de datos.**

- Hoy no hay prueba de exfiltración y los datos expuestos, aunque personales, no incluyen categorías especiales, credenciales en claro ni datos bancarios. El riesgo es relevante pero no se considera, con lo conocido, un alto riesgo acreditado.
- Se deja redactado el aviso para enviarlo de inmediato si aparece cualquier indicio de extracción (por ejemplo, un volumen saliente anómalo o datos aparecidos en foros), y se revisa la decisión cada 24 horas.
- Con independencia del art. 34, se contacta con los clientes cuyos pedidos se hayan visto afectados por el borrado o la modificación, por razones operativas y de transparencia.
- Si la AEPD lo requiere, la comunicación a afectados se hará sin objeciones.

Esta decisión se registra con su justificación y fecha, como exige el principio de responsabilidad proactiva. También se valora presentar una denuncia ante las Fuerzas y Cuerpos de Seguridad del Estado.

### 5.3 CERT/CSIRT y sus funciones

Un CERT o CSIRT es un equipo especializado en responder a incidentes de ciberseguridad. Sus funciones habituales son:

- Recibir y analizar las notificaciones de incidentes y clasificarlas.
- Asesorar y apoyar técnicamente en la contención, la erradicación y la recuperación.
- Coordinar con otros equipos, proveedores y autoridades, incluidas las fuerzas de seguridad.
- Emitir alertas, avisos de vulnerabilidades y buenas prácticas.
- Difundir inteligencia sobre amenazas y apoyar la concienciación.

Son un apoyo y un facilitador: no sustituyen al equipo técnico de la empresa afectada.

### 5.4 Dos equipos de respuesta

Datos comprobados en las webs oficiales en noviembre de 2026; conviene volver a verificarlos antes de entregar el trabajo.

| | **INCIBE-CERT** | **CCN-CERT** |
|---|---|---|
| Organismo | Instituto Nacional de Ciberseguridad (INCIBE) | Centro Criptológico Nacional (CCN), dependiente del CNI |
| Ámbito | CERT de referencia para ciudadanos y entidades de derecho privado en España | CERT gubernamental nacional: sector público, sistemas clasificados y empresas u organizaciones de interés estratégico |
| Funciones principales | Soporte técnico ante incidentes, coordinación con proveedores de Internet, otros CERT y fuerzas de seguridad, avisos y recursos de concienciación | Gestión de ciberincidentes del sector público, alerta temprana (SAT), guías CCN-STIC, herramientas y formación |
| Cómo contactar | Correo incidencias@incibe-cert.es, formulario web, línea gratuita 017, WhatsApp 900 116 117 y Telegram @INCIBE017. Dispone de claves públicas PGP para cifrar la información enviada | A través de su web (sección de notificación de incidentes y contacto) o de los correos info@ccn-cert.cni.es y sat@ccn-cert.cni.es |
| ¿Es el que corresponde a Mercado Norte? | **Sí**: es una empresa privada. Para las entidades privadas no obligadas por normativa sectorial, la notificación es voluntaria pero muy recomendable | No directamente: solo si la empresa prestara servicios al sector público o fuera de interés estratégico |
| Limitaciones | No tiene potestad para actuar sobre el incidente; asesora y facilita. En emergencias que requieran presencia policial se debe llamar al 112 | No está pensado para empresas privadas generales |

En el caso, Mercado Norte contactaría con INCIBE-CERT para apoyo y coordinación, y con la AEPD para la notificación legal de la brecha. Son canales distintos con finalidades distintas.

## 6. Simulación y defensa (10 %)

**Contexto.** Son las 09:40 del 16/10/2026. El script de monitorización ha marcado el día anterior como anómalo. El CISO convoca la reunión del equipo de respuesta.

**Participantes**

| Rol | Responsabilidad en la reunión |
|---|---|
| CISO | Dirige la respuesta y decide las acciones de seguridad |
| DBA | Estado de la BD, logs, copias y restauración |
| Desarrollo | Código, repositorio, secretos y aplicación |
| Legal/DPO | RGPD, notificaciones y riesgos legales |
| Dirección | Decisiones de negocio y comunicación |

### Escena 1: apertura y contención inicial

**CISO:** El detector marca un pico de DELETE y UPDATE de madrugada desde una IP que no es la de la aplicación. Lo tratamos como un incidente de seguridad real. DBA, ¿qué vemos?

**DBA:** Una conexión con el usuario de la aplicación a las 02:47 desde 203.0.113.45. En el binlog hay cientos de UPDATE y más de ochocientos DELETE sobre pedidos y clientes. Ese usuario puede borrar de todo.

**Desarrollo:** Ese usuario y esa contraseña estaban en un fichero del repositorio. Lo hemos encontrado en un commit del 5 de octubre. El repositorio es público.

**CISO:** Entonces la credencial está comprometida desde el 5. Primero contener: restringimos la BD a la IP del servidor de la app, cerramos el endpoint público y cerramos las sesiones del atacante. Antes de tocar nada, el DBA copia binlogs y logs y calcula el SHA-256.

**Dirección:** ¿Cuánto tiempo estará caída la tienda?

**CISO:** Lo mínimo posible, pero primero cerramos la puerta. Una tienda caída unas horas es recuperable; una BD que sigue abierta, no.

### Escena 2: legal y datos personales

**Legal/DPO:** Hay datos personales y el RGPD obliga a documentar la brecha. Las 72 horas corren desde la detección de esta mañana, así que tenemos hasta el lunes a las 09:15. ¿Sabemos si se han llevado datos?

**DBA:** No podemos asegurarlo ni descartarlo. El general log estaba apagado y el binlog no registra lecturas.

**Legal/DPO:** En caso de duda, se notifica. Preparo la primera notificación a la AEPD y la ampliaremos si hay novedades. Los afectados los decidimos más adelante, según lo que encontremos.

### Giro 1: otro servidor usa las mismas credenciales

**Desarrollo:** Dato importante: el servidor de pruebas y el de informes usan exactamente el mismo usuario y contraseña.

**Decisión (CISO):** Se rotan de inmediato las credenciales en todos los servidores y se revisan sus logs de conexión; los sistemas con esa credencial se consideran comprometidos hasta demostrar lo contrario. Se hace un inventario de dónde se reutiliza cada secreto.

**Justificación:** una credencial filtrada abre todas las puertas que abre. Limitar la rotación a la BD principal dejaría al atacante una vía alternativa. El coste de rotar es bajo frente al riesgo.

### Giro 2: aparecen indicios de extracción de datos

**DBA:** Los logs del proveedor cloud muestran un volumen de datos salientes muy superior al normal esa madrugada, hacia la misma IP.

**Decisión (Legal/DPO con el CISO):** Se pasa a considerar la exfiltración como probable. Se actualiza la notificación a la AEPD con este indicio y se activa la comunicación a los afectados (art. 34), con un aviso claro: qué datos pueden estar afectados, qué medidas se han tomado y qué deben hacer (cambiar contraseñas, estar atentos a phishing). Se valora denuncia.

**Justificación:** el volumen saliente, junto con el acceso total a las tablas, convierte un riesgo posible en un alto riesgo para los clientes. Retrasar el aviso les impediría protegerse, y el RGPD obliga a comunicar sin dilación.

### Giro 3: se detecta una puerta trasera activa

**DBA:** Hay un usuario de BD que no reconocemos, creado a las 03:05 con permisos amplios y acceso desde cualquier host, y un evento programado que lo recrea cada hora.

**Decisión (CISO):** No se reabre nada. Se eliminan el evento y el usuario, se revisan todos los usuarios, disparadores, procedimientos y tareas programadas, y se vuelve a comprobar tras la limpieza. Si el DBA no puede garantizar la integridad del servidor, se reconstruye el servidor desde cero y se restaura sobre él.

**Justificación:** mientras exista una puerta trasera, rotar la contraseña principal no sirve de nada: el atacante conserva acceso. Restaurar sobre un servidor que podría seguir comprometido desperdiciaría el esfuerzo.

### Giro 4: dirección pide reabrir la tienda ya

**Dirección:** Cada hora cerrados perdemos ventas. Quiero la tienda abierta ya.

**Decisión (CISO, con aprobación de dirección):** No se reabre hasta cumplir una lista mínima de comprobación: acceso de red restringido, credenciales nuevas con mínimo privilegio, puerta trasera eliminada, datos restaurados y verificados, y monitorización reforzada. Se ofrece una reapertura por fases (catálogo consultable y pedidos manuales mientras se completa la restauración) y un plan de comunicación a clientes.

**Justificación:** reabrir con el atacante todavía dentro o con datos incoherentes podría provocar un segundo incidente, con más pérdida de datos, más daño reputacional y mayor responsabilidad legal. La reapertura por fases da respuesta a la presión comercial sin asumir ese riesgo.

### Cierre de la reunión

**CISO:** Resumo: contención hecha, evidencias preservadas, rotación en todos los sistemas, notificación a la AEPD preparada, comunicación a afectados decidida según indicios, puerta trasera eliminada y reapertura condicionada a la lista de comprobación. Siguiente informe de situación a las 13:00. Quedan todos los acuerdos en la ficha del incidente.

## 7. Conclusiones, herramientas, resultados y fuentes

### 7.1 Lecciones aprendidas

1. **La causa fue humana y de proceso.** Un secreto en el código y un repositorio público: sin normas claras, sin revisión y sin escáner, un solo despiste bastó para abrir la BD al mundo.
2. **Ocultar la ruta no protege.** El endpoint de la BD era visible, y lo que falló fue el control de acceso: credenciales expuestas, sin lista de IP permitidas y con permisos excesivos.
3. **Borrar el secreto no basta.** El historial de Git conserva todo, así que la rotación inmediata es la medida que realmente cierra el problema.
4. **Lo que no se registra no se puede investigar.** Sin general log ni auditoría, la exfiltración queda como duda y obliga a actuar con la hipótesis más prudente.
5. **Una copia sin probar no es una copia.** Desactualizada y sin verificar, alarga la recuperación y deja pérdida de datos.
6. **El orden de la respuesta importa:** contener, preservar, rotar, erradicar y restaurar, en ese orden.
7. **El mínimo privilegio reduce el daño.** Un usuario que no pudiera borrar o alterar la estructura habría limitado el incidente.
8. **La detección rápida marca la diferencia**, aunque la regla del monitor sea sencilla y tenga limitaciones (atacante lento, ausencia de lecturas).
9. **Preparar la comunicación con antelación** (interna, AEPD, afectados, CERT) evita improvisar bajo presión y cumplir los plazos.

**Qué haríamos distinto.** Con lo aprendido, el orden de prioridades cambiaría: primero impedir que un secreto llegue al repositorio (hook y CI), después limitar lo que un secreto filtrado puede hacer (mínimo privilegio y red privada) y, en tercer lugar, poder detectarlo y reconstruirlo rápido (auditoría, alertas, copias probadas). Prevenir es lo más barato; detectar y recuperar es lo que evita que un fallo se convierta en una crisis.

**Limitaciones de este trabajo.** Los resultados se obtienen sobre una simulación, no sobre un entorno real:

- El laboratorio es una MariaDB local, sin el proveedor cloud ni el firewall perimetral reales, que solo se describen.
- Los datos de actividad son sintéticos, de modo que el rendimiento del detector solo demuestra el método.
- La regla del detector no cubre ataques lentos ni lecturas silenciosas.
- Las horas, los volúmenes y la IP del atacante son ficticios.
- La valoración del riesgo para los afectados descansa en supuestos sobre los datos almacenados.

**Plan de mejora priorizado**

| Plazo | Acción | Responsable |
|---|---|---|
| Inmediato (primeras 24 h) | Rotar credenciales, restringir la red de la BD, preservar evidencias, notificar a la AEPD | CISO, DBA y legal/DPO |
| 30 días | Gestor de secretos, gitleaks en hook y CI, repositorios privados, usuario de BD con mínimo privilegio | Desarrollo y DBA |
| 60 días | Auditoría activada con logs enviados a un sistema externo, alertas automáticas del monitor, copias cifradas y probadas | DBA y CISO |
| 90 días | Formación al personal y simulacro de incidente, revisión del plan de respuesta | CISO y dirección |

### 7.2 Herramientas utilizadas y resultados

| Herramienta | Para qué se usó | Resultado |
|---|---|---|
| Hook pre-commit del agente de seguridad | Bloquear commits con credenciales escritas en el código | Commit con secretos bloqueado; commit con el secreto leído del entorno, aceptado *(confirmar con las capturas)* |
| `monitor.py` (Python y PyMySQL) | Detectar días anómalos de actividad | 31 días analizados y 1 marcado (27/11) con los factores 2, 3 y 5. Total 6,4 veces la media, UPDATE 27,9 y DELETE 496,9; IP nueva 203.0.113.45 |
| MariaDB y cliente `mysql` | Laboratorio y ataque simulado | BD con 200 clientes y 540 pedidos; ataque con 270 UPDATE y 200 y 80 DELETE |
| `mariadb-dump` | Copia de seguridad previa al ataque | `backup_antiguo.sql`, 30.958 bytes |
| `mariadb-binlog` (mysqlbinlog) | Reconstruir los cambios y recuperar a un punto en el tiempo | Extracto de 226.102 bytes con 270, 200 y 80 filas; BD restaurada a 540 pedidos y 200 clientes |
| `Get-FileHash` (PowerShell) | Calcular el SHA-256 de las evidencias | Hashes de 12 ficheros (binlogs, índices, copia y extracto) |
| Agente de seguridad con Ollama (extensión propia) | Revisar el código antes de subirlo y detectar credenciales | Marca los secretos de `prueba_tienda.py` *(confirmar con la captura)* |

### 7.3 Fuentes consultadas

Pendiente de dar formato según la norma de citación que pida el curso, con fecha de consulta.

- Reglamento (UE) 2016/679 (RGPD): artículos 4.12, 33 y 34.
- Agencia Española de Protección de Datos (AEPD): guía para la gestión y notificación de brechas de datos personales.
- INCIBE-CERT: secciones de respuesta a incidentes y reporte de incidentes (incibe.es).
- CCN-CERT: sección de gestión y notificación de incidentes (ccn-cert.cni.es).
- Documentación oficial de MariaDB: registro binario y `mysqlbinlog`.
- Documentación de gitleaks y de Git (`git log`, `git filter-repo`).
- NIST SP 800-61, guía de gestión de incidentes de seguridad informática.
- NIST SP 800-160 vol. 2, ciberresiliencia.
- OWASP, Secrets Management Cheat Sheet.
- AbuseIPDB, VirusTotal y Shodan, para la consulta OSINT.
- Documentación de Ollama (ollama.com), para la API local de chat.
- Repositorio del agente de seguridad con Ollama: [ENLACE AL REPOSITORIO].

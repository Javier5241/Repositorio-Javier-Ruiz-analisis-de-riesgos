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

### Práctica 1: hook pre-commit con gitleaks

Aquí explico la prueba paso a paso y voy pegando las capturas. Lo que quiero demostrar es que un commit con una contraseña se bloquea antes de entrar en el historial.

1. Instalo gitleaks en Windows y creo un repositorio de prueba con `git init`.
2. Creo el fichero `.git/hooks/pre-commit` con este contenido (según la versión de gitleaks, el comando puede ser `gitleaks git --pre-commit --staged`):

```
#!/bin/sh
gitleaks protect --staged --verbose
```

3. Creo `config_demo.py` con una línea de prueba como `DB_PASSWORD = "contraseña-de-prueba"` (ficticia) y ejecuto `git add` y `git commit`.

*(Pega aquí la captura: commit bloqueado por gitleaks)*

4. Muevo el secreto a un `.env` que Git ignora (`.gitignore`) y repito el commit.

*(Pega aquí la captura: commit correcto)*

**Qué ha pasado:** *(explica aquí con tus palabras qué indicó gitleaks: fichero, línea y regla)*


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
| 2 | *(a completar con la prueba)* | *(a completar)* |
| 3 | *(a completar)* | *(a completar)* |
| 5 | *(a completar)* | *(a completar)* |

**Ejemplo de salida (valores ilustrativos)**

```
FECHA        SELECT  INSERT  UPDATE  DELETE  IPs  ESTADO
2026-10-14      212      35      18       2    3  normal
2026-10-15      198      41      22       1    3  normal
2026-10-16      305      38     480     910    4  <<< ANOMALÍA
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

Los resultados se interpretan con cautela: una IP puede ser de una VPN o un proxy, así que sirve como indicio, no como identificación del autor.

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

**Ejemplo con los valores ilustrativos.** Con unos 30 días normales, la media de DELETE es de unas 2 operaciones al día y la de UPDATE de unas 20. Con el factor 3, el umbral es de unos 6 DELETE y 60 UPDATE. El día 16/10 registra 910 DELETE (unas 455 veces la media) y 480 UPDATE (unas 24 veces), por lo que se marca sin ninguna duda. El número de IP distintas sube de 3 a 4, lo que apunta a un origen nuevo.

**Qué hacer cuando un día se marca.**

1. Comprobar si hay una causa legítima: campaña de ventas, migración o tarea de mantenimiento planificada.
2. Mirar de qué IP y a qué hora se concentra la actividad: operaciones de madrugada desde una IP que no es la del servidor de la aplicación son una señal fuerte.
3. Contrastar con el binlog y los logs de conexión para confirmar el origen.
4. Si no hay explicación, declarar el incidente y abrir la ficha del apartado 2.6.

**Cómo leer los falsos positivos y negativos.** Un día normal marcado por error cuesta tiempo al equipo, pero un ataque no detectado cuesta datos. En un negocio con datos personales conviene un umbral que prefiera falsas alarmas a ataques perdidos, de ahí que se compare el factor 3 con el 2 y el 5.

### Práctica 2: entorno atacado y detección

Aquí monto el laboratorio, lanzo el ataque simulado y preparo los datos para que el detector lo encuentre. El laboratorio es una MariaDB 13.2 en Windows (dentro de una máquina virtual de VirtualBox) con el binlog activado. Las fechas de las capturas son las reales del laboratorio (26 y 27/11/2026); las de octubre de la historia son ficticias, y el análisis es el mismo.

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

**8. Ejecución de `monitor.py`.** *(pendiente: pego aquí el código del script y la captura de su salida con el día marcado, y repito con los factores 2, 3 y 5)*

**Qué ha pasado:** *(explica aquí con tus palabras qué detecta el script y por qué marca ese día)*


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
| E-01 | Binlog 000012 | DBA | 16/10/2026, 10:05 | Servidor MariaDB | *(hash del laboratorio)* | Carpeta `evidencias/`, solo lectura | DBA → CISO |
| E-02 | Extracto del binlog | DBA | 16/10/2026, 10:30 | Derivado de E-01 | *(hash)* | `evidencias/` | CISO |
| E-03 | Log de errores y conexiones | DBA | 16/10/2026, 10:20 | Servidor MariaDB | *(hash)* | `evidencias/` | CISO |
| E-04 | Clon espejo del repositorio | Desarrollo | 16/10/2026, 10:45 | GitHub | *(hash del paquete)* | `evidencias/` | Desarrollo → CISO |
| E-05 | Captura de tráfico | CISO | 16/10/2026, 11:10 | Equipo de análisis | *(hash)* | `evidencias/` | CISO |
| E-06 | Logs del proveedor cloud | CISO | 16/10/2026, 11:30 | Consola cloud | *(hash)* | `evidencias/` | CISO → Legal |

Los hashes se completarán con los valores reales calculados en el laboratorio.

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

### Práctica 3: evidencias y línea temporal

Aquí investigo el día que marcó el detector.

1. Busco el commit de la contraseña simulada con `git log -S"DB_PASSWORD" --all`.

*(Pega aquí la captura: git log)*

2. Saco los eventos de ese día con `mysqlbinlog` y los guardo en un fichero.

*(Pega aquí la captura: extracto del binlog con los DELETE y UPDATE)*

3. Calculo el SHA-256 de las evidencias con `Get-FileHash`.

*(Pega aquí la captura: hashes)*

4. Capturo tráfico con Wireshark durante el ataque simulado (filtro `tcp.port == 3306`).

*(Pega aquí la captura: Wireshark)*

**Qué ha pasado:** *(explica qué has encontrado y ajusta la línea temporal del apartado 3.6 con las horas reales)*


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

**Repositorio:** (https://github.com/Javier5241/AgenteIA_RevisorCodigo)

**Cómo funciona.** Se arrastran ficheros o carpetas a la extensión y se aplican dos capas:

1. **Reglas fijas.** Un escáner busca contraseñas, claves de API, tokens, URLs con usuario y contraseña y claves privadas. No depende de la IA, y no marca lo que está bien hecho (por ejemplo, valores leídos con `os.environ` o valores de ejemplo como `changeme`). También avisa si hay un `.env` que no está en el `.gitignore`.
2. **IA opcional con Ollama.** Un modelo local revisa otros fallos: inyección SQL o de comandos, hashes débiles como md5, `eval` o `pickle`. Los secretos encontrados por las reglas se sustituyen por `<SECRETO_OCULTO>` antes de enviar nada al modelo.

El resultado es un informe ordenado por gravedad, con la línea afectada, la explicación y qué hacer, que se puede descargar en Markdown. Hay además una versión de línea de comandos y un hook pre-commit que bloquea el commit si encuentra credenciales, de modo que el control no depende de que alguien se acuerde de pasarlo.

**Qué habría cambiado en el caso.** El fichero que subió el desarrollador el 05/10/2026 tenía escritos el host, el usuario y la contraseña de la BD. El agente lo habría marcado como crítico, con la línea exacta, antes del commit, y el secreto no habría llegado al repositorio público. Convierte la norma «ningún secreto en el código» del apartado 1.2 en un control técnico y no solo en una regla escrita.

**Prueba.** Se ha probado con un fichero con fallos a propósito y valores inventados (`prueba_tienda.py`), que contiene 8 secretos escritos en el código, 3 casos bien hechos que no deben marcarse y 5 fallos que debe encontrar la IA. Las reglas deben marcar los 8 secretos como críticos y no marcar los 3 casos correctos.

*(Pega aquí la captura de la extensión analizando `prueba_tienda.py` y confirma el resultado real)*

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
| Tiempo de recuperación (MTTR) | A medir en el laboratorio | Desde la contención hasta tener la BD restaurada y verificada |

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

Aquí recupero la base de datos después del ataque simulado.

1. Antes del ataque hago una copia con `mysqldump` y anoto la posición del binlog.
2. Genero actividad normal, ejecuto el ataque y anoto la hora del primer comando.
3. Restauro la copia en una base de datos nueva y reaplico el binlog hasta justo antes del ataque con `mysqlbinlog`.

*(Pega aquí la captura: restauración y reaplicación del binlog)*

4. Comparo el número de filas antes y después.

*(Pega aquí la captura: comparación de recuentos)*

**Qué ha pasado:** *(explica qué se ha recuperado y qué queda por reconciliar)*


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

| Herramienta | Para qué se usó | Resultado (a completar con el laboratorio) |
|---|---|---|
| gitleaks (hook y escaneo) | Bloquear secretos en commits y buscarlos en el historial | Commit bloqueado; secreto detectado en el repositorio |
| trufflehog (opcional) | Segundo escáner del historial | Coincidencia con gitleaks |
| `monitor.py` (Python) | Detectar días anómalos de actividad | Día del ataque marcado; resultados con factores 2, 3 y 5 |
| MariaDB y cliente `mysql` | Laboratorio y ataque simulado | Tabla de actividad y comandos de ataque |
| `mysqlbinlog` | Reconstruir cambios y recuperación a un punto en el tiempo | Extracto con DELETE y UPDATE; BD restaurada |
| `git log`, `git show` | Analizar el commit con la contraseña | Fecha y autor del commit; ventana de exposición |
| `Get-FileHash` (PowerShell) | Calcular el SHA-256 de las evidencias | Hashes registrados en la cadena de custodia |
| Wireshark | Captura de tráfico del ataque simulado | Tráfico al puerto 3306 desde la IP del atacante |
| AbuseIPDB, VirusTotal, Shodan | OSINT de la IP sospechosa | Reputación y datos de la IP ficticia |
| `mysqldump` | Copia de seguridad previa al ataque | Base para la restauración |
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
- Repositorio del agente de seguridad con Ollama: (https://github.com/Javier5241/AgenteIA_RevisorCodigo).

# Informe LAB02 · Footprinting de Drupalia, S. L.

Módulo 5025 · Curso de Especialización en Ciberseguridad

## 1. Resumen ejecutivo

Hemos comprobado qué puede averiguar sobre Drupalia cualquier persona desde fuera, sin iniciar sesión en ningún sistema. Hemos obtenido la lista de sus servidores, incluidos equipos de la red interna, datos de su personal y documentos que delatan usuarios, programas y ubicación. También hemos recuperado una contraseña de base de datos que se creía borrada. Con esta información un atacante podría preparar un ataque muy dirigido. Las tres acciones urgentes son cambiar la contraseña y la clave de API filtradas, retirar la carpeta `.git` y `/privado/` de la web, y cerrar la transferencia de zona en ns1.

## 2. Datos y alcance

| Campo | Valor |
|---|---|
| Equipo | Equipo 2: Fernando, Lucas y Javi |
| Roles Sesión 01 | Fernando (documentalista) / Lucas (operador) |
| Roles Sesión 02 | Fernando (operador) / Lucas (documentalista) |
| Fechas | 10/12/2026 |
| Objetivo | drupalia.lab; 172.30.2.53, 172.30.2.54 y 172.30.2.80 |
| Permitido | DNS, AXFR, fuerza bruta e inversa en 172.30.2.0/24; análisis web; recon-ng contra drupalia.lab; AXFR a zonetransfer.me |
| Prohibido | Otras IP o dominios, escaneo de puertos, uso de credenciales, denegación de servicio |
| Despliegue correcto | Sí: tres contenedores arrancados, DNS y web responden |

## 3. Información de dominio y DNS

### 3.1. Anonimato

| Comprobación | Resultado | Captura |
|---|---|---|
| IP sin Tor (`curl https://check.torproject.org/api/ip`) | Error curl (60): certificado SSL no válido, posible filtrado de la red | 1 |
| IP con Tor (`proxychains4` + `curl`) | Error curl (7): sin conexión tras 30 s | 1 |

Proxychains solo redirige conexiones TCP. Las consultas DNS normales (UDP) salen directamente y delatan la IP de origen. Contra 172.30.2.0/24 Tor no tiene sentido: es una red interna de Kali a la que un nodo de salida no puede llegar. Que una red bloquee Tor es además una medida defensiva.

### 3.2. whois y registros públicos

| Comando | Resultado | Qué deducimos | Captura |
|---|---|---|---|
| `whois zonetransfer.me` | Connection refused | No se pudo consultar desde nuestra red | 7 |
| `dig @172.30.2.53 drupalia.lab MX` | 10 mail, 20 mx-backup | Dos servidores de correo; mail es el preferido | 2 |
| `dig @172.30.2.53 drupalia.lab TXT` | SPF con include:_spf.correo-externo.lab y site-verification | Usa un proveedor de correo externo, útil para suplantarlo en un engaño | 2 |
| `dig @172.30.2.53 _sip._tcp.drupalia.lab SRV` | voip, puerto 5060 | Tiene telefonía IP (SIP) | 2 |
| `dig @172.30.2.53 _dmarc.drupalia.lab TXT` | p=none | No se rechazan los correos suplantados, solo se informa | 2 |

### 3.3. Transferencia de zona

| Servidor | Comando | Resultado | Captura |
|---|---|---|---|
| zonetransfer.me | `dig axfr zonetransfer.me @nsztm1.digi.ninja` | Tiempo de espera agotado en el puerto 53 | 7 |
| ns2 | `dig @172.30.2.54 drupalia.lab AXFR` | Rechazada (Transfer failed) | 3 |
| ns1 | `dig @172.30.2.53 drupalia.lab AXFR` | Transfiere 23 registros. flag{AXFR_abierto_en_ns1} | 3 |
| Zona corp (ns1) | `dig @172.30.2.53 corp.drupalia.lab AXFR` | Transfiere 9 registros. flag{zona_interna_expuesta} | 3 |

ns1 permite la transferencia a cualquiera y ns2 la tiene restringida: cada servidor se configuró de forma distinta.

### 3.4. Fuerza bruta e inversa contra ns2

| Técnica | Comando | Nombres | Solo con esta técnica |
|---|---|---|---|
| Fuerza bruta (20 palabras, captura 9) | `dnsrecon -d drupalia.lab -n 172.30.2.54 -t brt -D diccionario.txt` | 8 | Ninguno |
| Resolución inversa | bucle con `dig -x` sobre 172.30.2.1-254 | 8 | legacy-crm (172.30.2.77) |
| Transferencia | referencia | 10 nombres con dirección o alias, más la zona corp | autodiscover y los equipos de corp |

La inversa encuentra legacy-crm porque solo tiene registro inverso (no está en la zona directa), y mx-backup porque no estaba en el diccionario. La inversa del rango no puede ver intranet (10.20.0.15), que está fuera de él. Para hallar más nombres haría falta un diccionario mayor.

### 3.5. Rastro dejado

| Técnica | Huella en el cliente | Línea de log | Nivel |
|---|---|---|---|
| whois | No: consulta al registro, no a Drupalia | No aplica | Pasivo |
| AXFR a ns1 | Sí | 20:43:33 client 172.30.2.1 transfer of 'drupalia.lab/IN': AXFR started (y corp a las 20:45:44) | Semipasivo |
| AXFR rechazada en ns2 | Sí | 20:43:33 client 172.30.2.1 zone transfer 'drupalia.lab/AXFR/IN' denied | Semipasivo |
| Fuerza bruta | Muchas consultas seguidas, visibles si se registran | No aparece en las líneas revisadas | Semipasivo (ruidoso) |

## 4. Información de la web

| Acción | Qué ha salido | Captura |
|---|---|---|
| `wget -r -np -p -e robots=off` a www y dev | Páginas, PDF, DOCX y foto | 4 |
| `grep` de comentarios y meta | Comentario de jmorales sobre dev y otro sobre /privado/ | 4 |
| `curl` a robots.txt y sus rutas | /privado/ 200 con listado; /copias/ 403; /admin/ 404 | 4 |
| `curl` a /privado/notas-migracion.txt | ERP 10.20.0.30, usuario svc_backup, aviso sobre /.git/. flag{robots_no_es_seguridad} | 8 |
| Sitio virtual dev.drupalia.lab | Entorno de desarrollo accesible. flag{subdominio_oculto_dev} | 4 |

Tecnología: la etiqueta meta generator declara Drupal 7.57 y las cabeceras muestran nginx/1.31.10. En la siguiente fase se buscarían vulnerabilidades conocidas de esas versiones.

robots.txt no protege nada: es público, es solo una petición a los buscadores y señala las rutas que se quieren ocultar. El servidor distingue www de dev por la cabecera Host.

## 5. Archivos y metadatos

| Fichero | Tipo real | Metadatos | Qué revela | Captura |
|---|---|---|---|---|
| memoria-anual-2025.pdf | PDF 1.4 | Autor jmorales, Word 2013, asunto Uso interno. flag{metadatos_delatores} | Usuario interno y versión ofimática | 5 |
| procedimiento-teletrabajo.docx | Word 2007+ | lortega, admin.sistemas, versión 15.0, plantilla `\\fileserv.corp.drupalia.lab\plantillas` | Usuarios, servidor de ficheros y recurso compartido | 5 |
| foto-oficina.jpg | JPEG | Canon EOS 2000D, Lucia Ortega, GPS 37°23'21,6" N 5°59'13,2" O | Ubicación de la oficina y autora | 5 |

La ruta de la plantilla confirma fileserv, que ya aparecía en la zona corp. Conocer Word 2013 permite preparar un documento malicioso a medida; la ubicación y los nombres facilitan visitas o engaños.

## 6. Buscadores y Shodan

| # | Consulta | Qué buscaría | Hallazgo |
|---|---|---|---|
| 1 | `site:drupalia.lab -site:www.drupalia.lab` | Subdominios | dev |
| 2 | `site:drupalia.lab filetype:pdf OR filetype:docx` | Documentos | PDF y DOCX con metadatos |
| 3 | `site:drupalia.lab intitle:"index of"` | Listados abiertos | /privado/ |
| 4 | `site:drupalia.lab inurl:.git` | Repositorios expuestos | /.git/ |
| 5 | `site:drupalia.lab "@drupalia.lab"` | Correos | Direcciones del personal |
| S1 | `hostname:drupalia.lab` | Servidores expuestos del dominio | Servidores web y VPN |
| S2 | `http.html:"Drupal 7.57" hostname:drupalia.lab` | Webs con esa versión declarada | Versión del gestor |

## 7. Personas y filtraciones

### 7.1. Personas e identidades

| Persona o usuario | Cargo | Correo | Usuario interno | Fuente |
|---|---|---|---|---|
| Andrés Vidal | Desarrollador web | avidal@drupalia.lab | No aparece | Historial de Git, equipo.html |
| Lucía Ortega | Responsable de sistemas | lortega@drupalia.lab | lortega | DOCX, foto, equipo.html |
| Juan Morales | Director técnico | jmorales@drupalia.lab | jmorales | PDF, comentario HTML, equipo.html |
| Carmen Sáez | Administración y RR. HH. | csaez@drupalia.lab | No aparece | equipo.html |
| Cuenta de servicio | Copias | No aplica | svc_backup | Notas de migración |
| Cuenta administrativa | Sistemas | No aplica | admin.sistemas | DOCX |

Patrón de correo: inicial del nombre más primer apellido, confirmado en las cuatro direcciones de equipo.html. También se publican info@ y rrhh@. Con una lista de empleados se podría generar una dirección probable para cada uno.

### 7.2. Filtraciones

| Qué | Dónde | Cómo | Captura |
|---|---|---|---|
| Contraseña del usuario portal en 10.20.0.30 (Dr0p********) | Historial de /.git/ | `wget` del directorio y `git log --all -p` | 6 |
| Clave de API: flag{git_nunca_olvida} | Mismo historial | Igual | 6 |

No se ha probado ninguna credencial. El commit que las quitó solo añadió una versión nueva; la anterior sigue en el historial. Hay que cambiar los secretos y además limpiar el historial (por ejemplo con `git filter-repo`).

### 7.3. recon-ng

| Paso | Comando | Resultado |
|---|---|---|
| Preparar | `workspaces create drupalia`; `options set NAMESERVER 172.30.2.54`; `db insert domains` | Workspace con drupalia.lab |
| Fuerza bruta | `modules load recon/domains-hosts/brute_hosts`; `run` | 8 hosts |
| Informe | `modules load reporting/html`; `run` | Ejecutado |

Aporta una base de datos ordenada por proyecto e informes automáticos. No encontró autodiscover, mx-backup, legacy-crm ni la zona corp: dependía del mismo diccionario y no usamos resolución inversa.

## 8. Mapa de activos

| Activo | IP | Pública o interna | Qué es | Fuente | Interés |
|---|---|---|---|---|---|
| ns1 | 172.30.2.53 | Pública | DNS con AXFR abierta | NS, AXFR | Alto |
| ns2 | 172.30.2.54 | Pública | DNS | NS, brt | Bajo |
| www | 172.30.2.80 | Pública | Web con .git y /privado/ | AXFR, brt, rvl | Alto |
| dev | 172.30.2.80 | Pública | Desarrollo | AXFR, brt, HTML | Alto |
| mail | 172.30.2.25 | Pública | Correo principal | MX, AXFR, brt, rvl | Medio |
| mx-backup | 172.30.2.26 | Pública | Correo secundario | MX, AXFR, rvl | Medio |
| autodiscover | alias de mail | Pública | Configuración de correo | AXFR | Bajo |
| vpn | 172.30.2.90 | Pública | Acceso remoto | AXFR, brt, rvl | Alto |
| voip | 172.30.2.95 | Pública | Telefonía | SRV, AXFR, brt, rvl | Medio |
| legacy-crm | 172.30.2.77 | Pública | CRM antiguo olvidado | rvl | Alto |
| intranet | 10.20.0.15 | Interna | Intranet | AXFR, brt | Medio |
| dc01.corp | 10.20.0.10 | Interna | Controlador de dominio (por el nombre) | AXFR | Alto |
| fileserv.corp | 10.20.0.20 | Interna | Ficheros | AXFR, DOCX | Alto |
| erp.corp | 10.20.0.30 | Interna | ERP y base de datos | AXFR, notas, Git | Alto |
| copias.corp | 10.20.0.40 | Interna | Copias de seguridad | AXFR | Alto |
| impresora.corp | 10.20.0.50 | Interna | Impresora | AXFR | Bajo |

Cadena de pistas: AXFR en ns1 → subdominio dev y zona corp. Comentarios HTML → /privado/ → notas de migración → /.git/ → historial con la contraseña.

## 9. Hallazgos y recomendaciones

| # | Fallo | Causa | Gravedad | Corrección | Comprobación |
|---|---|---|---|---|---|
| 1 | Repositorio .git público con credenciales en el historial | Se copió el repositorio a la web | Crítica | Cambiar contraseña y clave, retirar .git, limpiar historial | `curl` a /.git/HEAD devuelve 403 o 404 |
| 2 | AXFR abierta en ns1, incluida la zona interna | allow-transfer sin restringir y zona interna en DNS público | Alta | Restringir allow-transfer y retirar corp del DNS público | `dig AXFR` falla en ambas zonas |
| 3 | /privado/ con listado y notas internas | Directorio sin control de acceso | Alta | Retirarlo o protegerlo y desactivar el listado | `curl` devuelve 403 o 404 |
| 4 | Entorno de desarrollo accesible | Sitio dev publicado | Media | Limitar a VPN | No responde desde fuera |
| 5 | Metadatos en documentos y fotos | No se limpian antes de publicar | Media | Eliminar metadatos | `exiftool` no muestra usuarios, rutas ni GPS |
| 6 | DMARC en p=none | Política solo de observación | Media | Pasar a quarantine y luego reject | `dig` del TXT _dmarc |
| 7 | Comentarios y versión visibles en la web | No se revisa antes de publicar | Media | Quitar comentarios, meta generator y server_tokens | `curl` no los muestra |

## 10. Conclusiones

El riesgo global es alto: sin entrar en ningún sistema se obtiene el plano de la red interna, usuarios, patrón de correo y un secreto de base de datos. Un atacante podría enumerar los servicios descubiertos, preparar correos de suplantación y aprovechar la versión del gestor. Lo que más nos ha sorprendido es que una contraseña supuestamente borrada siguiera en el historial de Git, a la vista de cualquiera.

## 11. Uso de la IA

| Qué preguntamos | Qué aprendimos | Errores de la IA |
|---|---|---|
| Consultar y asegurar qué hacer, interpretar salidas y consejos al redactar este informe | Que borrar algo en Git no lo elimina y que un DNS mal configurado enseña la red interna | Un grep de los logs no devolvió nada y un comando de dnsrecon para la inversa dio error; se detectó al ver la salida |

Datos compartidos con la IA: salidas del laboratorio.

## Anexo · Capturas

### Captura 1 · Tor

![Captura 1](capturas/c1.png)

### Captura 2 · Registros DNS

![Captura 2](capturas/c2.png)

### Captura 3 · Transferencias de zona

![Captura 3](capturas/c3.png)

### Captura 4 · Web y robots.txt

![Captura 4](capturas/c4.png)

### Captura 5 · Metadatos

![Captura 5](capturas/c5.png)

### Captura 6 · Historial de Git

![Captura 6](capturas/c6.png)

### Captura 7 · whois y zonetransfer.me

![Captura 7](capturas/c7.png)

### Captura 8 · Notas de migración

![Captura 8](capturas/c8.png)

### Captura 9 · Fuerza bruta

![Captura 9](capturas/c9.png)
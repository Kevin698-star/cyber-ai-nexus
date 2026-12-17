:- module(knowledge, [threat/5, indicator/2, rule/3, countermeasure/3, transition/2, vulnerability/3, control/3, category/2, rule_note/2]).
:- encoding(utf8).
% threat(ID, nombre, riesgo_base 1..4, etapa 0..5, descripción).
threat(port_scan,'Escaneo de puertos',2,1,'Exploración de servicios de red. Puede ser una auditoría legítima.').
threat(brute_force,'Fuerza bruta',3,2,'Intentos repetidos de autenticación desde un origen.').
threat(dos,'Denegación de servicio (DoS)',3,0,'Saturación de un servicio asociada a un origen dominante.').
threat(ddos,'Denegación distribuida (DDoS)',3,0,'Saturación asociada a múltiples orígenes.').
threat(sql_injection,'Inyección SQL',3,2,'Patrones de entrada y señales de manipulación de consultas.').
threat(xss,'Cross-site scripting (XSS)',2,2,'Entrada con script y señales de contenido activo no confiable.').
threat(arp_spoofing,'ARP spoofing',3,2,'Alteración sospechosa de asociaciones IP/MAC.').
threat(mitm,'Intermediario (MITM)',3,3,'Indicios de alteración del canal de comunicaciones.').
threat(ransomware,'Ransomware',4,5,'Cifrado inesperado o cambios masivos con señales adicionales.').
threat(phishing,'Phishing',2,1,'Mensajes que simulan una entidad para solicitar datos o inducir acciones.').
threat(exfiltration,'Exfiltración de datos',4,5,'Transferencia no autorizada de información hacia el exterior.').
threat(privilege_escalation,'Escalada de privilegios',3,4,'Cambios de privilegio sin autorización verificada.').
threat(backdoor,'Puerta trasera',3,4,'Persistencia o servicios remotos no autorizados.').
threat(unauthorized_access,'Acceso no autorizado',3,3,'Autenticación exitosa con señales adicionales de acceso indebido.').
threat(dns_spoofing,'DNS spoofing',3,2,'Respuestas de resolución inconsistentes con referencias confiables.').
threat(malware,'Malware',3,4,'Actividad ejecutable sospechosa corroborada por detección de seguridad.').
threat(weak_password,'Contraseñas débiles',3,0,'Credenciales débiles sin controles compensatorios.').
threat(insecure_wifi,'WiFi inseguro',3,0,'Red inalámbrica sin cifrado robusto con acceso no controlado.').
threat(social_engineering,'Ingeniería social',2,1,'Manipulación humana para eludir un procedimiento de seguridad.').
threat(unpatched,'Sistemas desactualizados',3,0,'Actualización de seguridad pendiente en un activo expuesto.').
threat(no_backups,'Falta de respaldos',3,0,'Datos importantes sin copia recuperable ni alternativa de restauración.').
threat(missing_mfa,'Ausencia de MFA',2,0,'Cuenta sensible protegida solo con un factor.').
threat(firewall_gap,'Firewall permisivo',3,0,'Servicio innecesario expuesto por reglas permisivas.').
threat(data_exposure,'Exposición de información sensible',4,0,'Datos sensibles accesibles por identidades no autorizadas.').
threat(remote_config,'Servicio remoto sin revisión',1,0,'Servicio remoto interno que carece de revisión documentada.').

% Las etiquetas son preguntas; no presuponen que el indicador esté presente.
indicator(many_ports,'¿Se observaron conexiones a muchos puertos en una ventana corta?').
indicator(scan_pattern,'¿Se observó un patrón de exploración de servicios?').
indicator(scan_alert,'¿Existe una alerta IDS específica de escaneo?').
indicator(failed_logins,'¿Hubo numerosos intentos fallidos de autenticación en un intervalo corto?').
indicator(same_origin,'¿Los intentos se concentraron en un mismo origen?').
indicator(auth_alert,'¿Existe una alerta IDS específica de fuerza bruta?').
indicator(high_traffic,'¿Se observó tráfico anormalmente alto?').
indicator(service_unavailable,'¿El servicio presentó degradación o indisponibilidad?').
indicator(single_origin,'¿La mayor parte del tráfico provino de un origen dominante?').
indicator(many_origins,'¿El tráfico anómalo provino de múltiples orígenes?').
indicator(sql_pattern,'¿Se detectó un patrón de entrada compatible con inyección SQL?').
indicator(sql_error,'¿La aplicación registró errores SQL anómalos relacionados?').
indicator(sql_alert,'¿Existe una alerta IDS específica de inyección SQL?').
indicator(script_pattern,'¿La entrada contiene un patrón de script sospechoso?').
indicator(untrusted_render,'¿Se observó contenido activo no confiable reflejado o almacenado?').
indicator(xss_alert,'¿Existe una alerta IDS específica de XSS?').
indicator(mac_change,'¿Cambió inesperadamente la asociación IP-MAC?').
indicator(arp_anomaly,'¿Se observaron respuestas ARP inconsistentes?').
indicator(arp_alert,'¿Existe una alerta IDS específica de ARP spoofing?').
indicator(certificate_mismatch,'¿Se detectó un certificado o identidad del canal inesperado?').
indicator(traffic_interception,'¿Hay indicios independientes de interceptación o redirección del tráfico?').
indicator(route_anomaly,'¿Se observó una alteración inesperada de la ruta o puerta de enlace?').
indicator(mass_file_changes,'¿Hubo modificaciones masivas de archivos?').
indicator(unexpected_encryption,'¿Se observó cifrado inesperado de archivos?').
indicator(ransom_note,'¿Se encontró una nota de rescate?').
indicator(ransom_alert,'¿Existe una alerta de seguridad específica de ransomware?').
indicator(deceptive_sender,'¿El remitente suplanta a una entidad o identidad conocida?').
indicator(credential_request,'¿El mensaje solicita credenciales u otra información sensible?').
indicator(suspicious_link,'¿El mensaje contiene un enlace sospechoso?').
indicator(phishing_alert,'¿Existe una alerta específica de phishing?').
indicator(outbound_spike,'¿Hubo una transferencia saliente fuera de la línea base?').
indicator(unapproved_destination,'¿El destino de la transferencia no está autorizado?').
indicator(sensitive_data,'¿La información transferida está identificada como sensible?').
indicator(dlp_alert,'¿Existe una alerta de prevención de pérdida de datos?').
indicator(privilege_change,'¿Se observó un cambio inesperado de privilegios?').
indicator(unapproved_change,'¿Se verificó que el cambio no tenía autorización?').
indicator(new_admin,'¿Se creó una cuenta administrativa inesperada?').
indicator(unknown_service,'¿Apareció un servicio remoto no reconocido?').
indicator(persistence_change,'¿Se detectó una modificación inesperada de persistencia?').
indicator(unapproved_service,'¿Se verificó que el servicio o acceso no está autorizado?').
indicator(successful_login,'¿Se registró una autenticación exitosa?').
indicator(anomalous_login,'¿La autenticación ocurrió fuera del comportamiento esperado?').
indicator(unapproved_login,'¿Hay evidencia de que la autenticación no estaba autorizada?').
indicator(dns_mismatch,'¿Hay respuestas DNS incompatibles con una referencia confiable?').
indicator(dns_redirect,'¿Se detectó redirección inesperada hacia otro destino?').
indicator(dns_alert,'¿Existe una alerta IDS específica de manipulación DNS?').
indicator(stolen_session,'¿Existe evidencia de que la sesión o token fue robado?').
indicator(malware_alert,'¿Una herramienta de seguridad detectó un ejecutable potencialmente malicioso?').
indicator(unexpected_execution,'¿Se observó ejecución inesperada de ese programa?').
indicator(weak_credentials,'¿Se confirmó el uso de contraseñas débiles o reutilizadas?').
indicator(no_mfa,'¿Las cuentas relevantes carecen de MFA?').
indicator(wifi_weak_encryption,'¿La red WiFi usa cifrado obsoleto o está abierta?').
indicator(wifi_untrusted_access,'¿Dispositivos no confiables pueden acceder a la red interna?').
indicator(identity_pressure,'¿Una persona presiona invocando urgencia o autoridad?').
indicator(bypass_procedure,'¿Solicita omitir un procedimiento de verificación?').
indicator(missing_security_patch,'¿Se confirmó una actualización de seguridad pendiente?').
indicator(exposed_asset,'¿El activo es accesible desde redes no confiables?').
indicator(important_data,'¿El activo contiene datos importantes para la operación?').
indicator(no_recoverable_backup,'¿Se comprobó que no existe una copia recuperable?').
indicator(privileged_account,'¿La cuenta tiene acceso administrativo o sensible?').
indicator(permissive_firewall,'¿El firewall permite tráfico entrante no necesario?').
indicator(unneeded_service,'¿Existe un servicio accesible que no se requiere?').
indicator(public_sensitive_data,'¿Se verificó que datos sensibles son accesibles sin autorización?').
indicator(access_verified,'¿La exposición fue comprobada mediante revisión autorizada?').
indicator(internal_remote_service,'¿Existe un servicio remoto limitado a la red interna?').
indicator(missing_config_review,'¿Falta una revisión documentada de su configuración?').

% Alternativas por amenaza: cada regla es una conjunción; las alternativas son disyunciones.
% R01: Diagnostica exploración por patrón de conexiones.
rule(r01,port_scan,[many_ports,scan_pattern]).
% R02: Diagnostica exploración corroborada por una alerta IDS.
rule(r02,port_scan,[many_ports,scan_alert]).
% R03: Diagnostica intentos repetidos desde un origen.
rule(r03,brute_force,[failed_logins,same_origin]).
% R04: Diagnostica intentos repetidos corroborados por IDS.
rule(r04,brute_force,[failed_logins,auth_alert]).
% R05: Diagnostica saturación con un origen dominante.
rule(r05,dos,[high_traffic,service_unavailable,single_origin]).
% R06: Diagnostica saturación con múltiples orígenes.
rule(r06,ddos,[high_traffic,service_unavailable,many_origins]).
% R07: Diagnostica manipulación de consultas corroborada por errores.
rule(r07,sql_injection,[sql_pattern,sql_error]).
% R08: Diagnostica entrada SQL sospechosa corroborada por IDS.
rule(r08,sql_injection,[sql_pattern,sql_alert]).
% R09: Diagnostica contenido activo no confiable observado.
rule(r09,xss,[script_pattern,untrusted_render]).
% R10: Diagnostica entrada de script corroborada por IDS.
rule(r10,xss,[script_pattern,xss_alert]).
% R11: Diagnostica asociación IP-MAC alterada con respuestas ARP anómalas.
rule(r11,arp_spoofing,[mac_change,arp_anomaly]).
% R12: Diagnostica anomalía ARP corroborada por IDS.
rule(r12,arp_spoofing,[arp_anomaly,arp_alert]).
% R13: Diagnostica identidad del canal inesperada con indicios de interceptación.
rule(r13,mitm,[certificate_mismatch,traffic_interception]).
% R14: Diagnostica ruta alterada con indicios de interceptación.
rule(r14,mitm,[route_anomaly,traffic_interception]).
% R15: Diagnostica cifrado masivo con nota de rescate.
rule(r15,ransomware,[mass_file_changes,unexpected_encryption,ransom_note]).
% R16: Diagnostica cifrado inesperado corroborado por alerta.
rule(r16,ransomware,[unexpected_encryption,ransom_alert]).
% R17: Diagnostica suplantación que solicita credenciales con enlace sospechoso.
rule(r17,phishing,[deceptive_sender,credential_request,suspicious_link]).
% R18: Diagnostica enlace sospechoso corroborado por alerta.
rule(r18,phishing,[suspicious_link,phishing_alert]).
% R19: Diagnostica transferencia sensible a destino no autorizado.
rule(r19,exfiltration,[outbound_spike,unapproved_destination,sensitive_data]).
% R20: Diagnostica transferencia anómala corroborada por alerta DLP.
rule(r20,exfiltration,[outbound_spike,dlp_alert]).
% R21: Diagnostica cambio de privilegios no autorizado.
rule(r21,privilege_escalation,[privilege_change,unapproved_change]).
% R22: Diagnostica cuenta administrativa nueva sin autorización.
rule(r22,privilege_escalation,[new_admin,unapproved_change]).
% R23: Diagnostica servicio desconocido sin autorización.
rule(r23,backdoor,[unknown_service,unapproved_service]).
% R24: Diagnostica persistencia no autorizada sin exigir servicio nuevo.
rule(r24,backdoor,[persistence_change,unapproved_service]).
% R25: Diagnostica autenticación exitosa no autorizada.
rule(r25,unauthorized_access,[successful_login,unapproved_login]).
% R26: Diagnostica autenticación anómala con evidencia de sesión robada.
rule(r26,unauthorized_access,[successful_login,anomalous_login,stolen_session]).
% R27: Diagnostica resolución DNS inconsistente con redirección.
rule(r27,dns_spoofing,[dns_mismatch,dns_redirect]).
% R28: Diagnostica resolución inconsistente corroborada por IDS.
rule(r28,dns_spoofing,[dns_mismatch,dns_alert]).
% R29: Diagnostica ejecución sospechosa corroborada por una alerta de malware.
rule(r29,malware,[malware_alert,unexpected_execution]).
% R30: Diagnostica credenciales débiles sin mfa.
rule(r30,weak_password,[weak_credentials,no_mfa]).
% R31: Diagnostica red wifi débil con acceso no confiable.
rule(r31,insecure_wifi,[wifi_weak_encryption,wifi_untrusted_access]).
% R32: Diagnostica presión para eludir verificaciones.
rule(r32,social_engineering,[identity_pressure,bypass_procedure]).
% R33: Diagnostica parche pendiente en activo expuesto.
rule(r33,unpatched,[missing_security_patch,exposed_asset]).
% R34: Diagnostica datos importantes sin respaldo recuperable.
rule(r34,no_backups,[important_data,no_recoverable_backup]).
% R35: Diagnostica cuenta sensible sin autenticación multifactor.
rule(r35,missing_mfa,[privileged_account,no_mfa]).
% R36: Diagnostica servicio innecesario expuesto por firewall.
rule(r36,firewall_gap,[permissive_firewall,unneeded_service]).
% R37: Diagnostica acceso a datos sensibles comprobado.
rule(r37,data_exposure,[public_sensitive_data,access_verified]).
% R38: Diagnostica servicio remoto interno pendiente de revisión.
rule(r38,remote_config,[internal_remote_service,missing_config_review]).

countermeasure(port_scan,1,'Revisar registros y confirmar si existe un escaneo autorizado.').
countermeasure(port_scan,2,'Reducir exposición de servicios innecesarios y revisar el firewall.').
countermeasure(brute_force,1,'Revisar autenticaciones, limitar intentos y evaluar bloqueo temporal.').
countermeasure(brute_force,2,'Aplicar MFA y revisar credenciales potencialmente expuestas.').
countermeasure(dos,1,'Validar la saturación y aplicar límites de tráfico adecuados.').
countermeasure(dos,2,'Coordinar la recuperación del servicio con el equipo de operaciones.').
countermeasure(ddos,1,'Coordinar mitigación con el proveedor de red o servicio de protección DDoS.').
countermeasure(ddos,2,'Aplicar filtrado y límites de tráfico sin afectar a usuarios legítimos.').
countermeasure(sql_injection,1,'Revisar registros de aplicación y preservar evidencias.').
countermeasure(sql_injection,2,'Utilizar consultas parametrizadas y privilegios mínimos en la base de datos.').
countermeasure(xss,1,'Revisar validación y codificación contextual de salidas.').
countermeasure(xss,2,'Aplicar una política CSP adecuada y revisar sesiones afectadas.').
countermeasure(arp_spoofing,1,'Verificar asociaciones IP-MAC con una fuente confiable.').
countermeasure(arp_spoofing,2,'Evaluar inspección ARP dinámica y segmentación de red.').
countermeasure(mitm,1,'Verificar certificados, rutas y conexiones mediante un canal confiable.').
countermeasure(mitm,2,'Evaluar aislamiento del segmento y rotación de credenciales expuestas.').
countermeasure(ransomware,1,'Aislar equipos afectados de la red y activar respuesta a incidentes.').
countermeasure(ransomware,2,'Preservar evidencias y comprobar respaldos antes de recuperar.').
countermeasure(phishing,1,'No abrir enlaces; verificar remitente por un canal independiente.').
countermeasure(phishing,2,'Reportar el mensaje y revisar credenciales si fueron ingresadas.').
countermeasure(exfiltration,1,'Validar y contener las transferencias no autorizadas preservando registros.').
countermeasure(exfiltration,2,'Revisar alcance, clasificación de datos y controles de salida.').
countermeasure(privilege_escalation,1,'Auditar cambios de permisos y cuentas administrativas.').
countermeasure(privilege_escalation,2,'Revocar permisos no autorizados mediante el procedimiento de incidentes.').
countermeasure(backdoor,1,'Aislar el activo si se confirma el compromiso y preservar evidencias.').
countermeasure(backdoor,2,'Revisar servicios, persistencia y configuración de acceso remoto.').
countermeasure(unauthorized_access,1,'Validar identidad y revocar sesiones sospechosas según el procedimiento.').
countermeasure(unauthorized_access,2,'Revisar actividad posterior, credenciales y MFA.').
countermeasure(dns_spoofing,1,'Comparar registros con resolutores y fuentes DNS confiables.').
countermeasure(dns_spoofing,2,'Revisar configuración DNS y evaluar validación DNSSEC.').
countermeasure(malware,1,'Aislar el equipo si se confirma el compromiso; preservar evidencias.').
countermeasure(malware,2,'Analizar el archivo con herramientas de seguridad autorizadas.').
countermeasure(weak_password,1,'Cambiar credenciales débiles o reutilizadas.').
countermeasure(weak_password,2,'Activar MFA y usar un gestor de contraseñas.').
countermeasure(insecure_wifi,1,'Configurar WPA2-AES o WPA3 y credenciales robustas.').
countermeasure(insecure_wifi,2,'Separar invitados y activos internos.').
countermeasure(social_engineering,1,'Validar la solicitud por un canal independiente.').
countermeasure(social_engineering,2,'Reportar el intento y no compartir información sensible.').
countermeasure(unpatched,1,'Priorizar el parche tras validar compatibilidad.').
countermeasure(unpatched,2,'Reducir exposición mientras se aplica la actualización.').
countermeasure(no_backups,1,'Crear copias protegidas e independientes.').
countermeasure(no_backups,2,'Probar la restauración periódicamente.').
countermeasure(missing_mfa,1,'Activar MFA resistente al phishing si es posible.').
countermeasure(missing_mfa,2,'Revisar políticas de acceso y sesiones.').
countermeasure(firewall_gap,1,'Restringir reglas a los flujos necesarios.').
countermeasure(firewall_gap,2,'Deshabilitar servicios innecesarios tras revisión.').
countermeasure(data_exposure,1,'Restringir acceso y preservar evidencias.').
countermeasure(data_exposure,2,'Evaluar alcance y activar el procedimiento de incidentes.').
countermeasure(remote_config,1,'Programar una revisión de configuración y permisos.').
countermeasure(remote_config,2,'Documentar propietario, necesidad y controles del servicio.').

% Grafo dirigido de relaciones plausibles; no representa causalidad demostrada.
transition(port_scan,brute_force).
transition(port_scan,sql_injection).
transition(port_scan,xss).
transition(phishing,unauthorized_access).
transition(brute_force,unauthorized_access).
transition(sql_injection,unauthorized_access).
transition(xss,unauthorized_access).
transition(arp_spoofing,mitm).
transition(dns_spoofing,mitm).
transition(mitm,privilege_escalation).
transition(unauthorized_access,privilege_escalation).
transition(unauthorized_access,backdoor).
transition(unauthorized_access,exfiltration).
transition(privilege_escalation,ransomware).
transition(privilege_escalation,exfiltration).
transition(backdoor,ransomware).
transition(backdoor,exfiltration).

% Vulnerabilidades relacionadas: no se infieren automáticamente como presentes.
:- discontiguous category/2, vulnerability/3, control/3.
category(malware,attack).
vulnerability(malware,v_malware,'Ejecución de software no confiable').
control(malware,c_malware,'Control de aplicaciones y protección endpoint').
category(weak_password,vulnerability).
vulnerability(weak_password,v_weak_password,'Credenciales débiles').
control(weak_password,c_weak_password,'Autenticación multifactor y política de contraseñas').
category(insecure_wifi,vulnerability).
vulnerability(insecure_wifi,v_insecure_wifi,'Cifrado WiFi obsoleto').
control(insecure_wifi,c_insecure_wifi,'WPA2-AES o WPA3 y segmentación').
category(social_engineering,attack).
vulnerability(social_engineering,v_social_engineering,'Procedimientos de verificación débiles').
control(social_engineering,c_social_engineering,'Verificación independiente y capacitación').
category(unpatched,vulnerability).
vulnerability(unpatched,v_unpatched,'Parche de seguridad pendiente').
control(unpatched,c_unpatched,'Gestión de parches e inventario').
category(no_backups,control_gap).
vulnerability(no_backups,v_no_backups,'Ausencia de respaldo recuperable').
control(no_backups,c_no_backups,'Copias aisladas y pruebas de restauración').
category(missing_mfa,control_gap).
vulnerability(missing_mfa,v_missing_mfa,'Autenticación de un solo factor').
control(missing_mfa,c_missing_mfa,'MFA resistente al phishing').
category(firewall_gap,control_gap).
vulnerability(firewall_gap,v_firewall_gap,'Reglas permisivas').
control(firewall_gap,c_firewall_gap,'Política de mínimo acceso').
category(data_exposure,vulnerability).
vulnerability(data_exposure,v_data_exposure,'Permisos excesivos sobre datos').
control(data_exposure,c_data_exposure,'Control de acceso y revisión de permisos').
category(remote_config,control_gap).
vulnerability(remote_config,v_remote_config,'Configuración no revisada').
control(remote_config,c_remote_config,'Revisión periódica de configuración').
category(port_scan,attack).
vulnerability(port_scan,v_port_scan,'Servicios expuestos').
control(port_scan,c_port_scan,'Inventario y filtrado de puertos').
category(brute_force,attack).
vulnerability(brute_force,v_brute_force,'Autenticación susceptible a intentos repetidos').
control(brute_force,c_brute_force,'MFA y límites de autenticación').
category(dos,attack).
vulnerability(dos,v_dos,'Capacidad limitada del servicio').
control(dos,c_dos,'Límites de tráfico y capacidad').
category(ddos,attack).
vulnerability(ddos,v_ddos,'Capacidad insuficiente ante tráfico distribuido').
control(ddos,c_ddos,'Mitigación DDoS').
category(sql_injection,attack).
vulnerability(sql_injection,v_sql_injection,'Consultas no parametrizadas').
control(sql_injection,c_sql_injection,'Consultas parametrizadas').
category(xss,attack).
vulnerability(xss,v_xss,'Salida de contenido no codificada').
control(xss,c_xss,'Codificación contextual y CSP').
category(arp_spoofing,attack).
vulnerability(arp_spoofing,v_arp_spoofing,'Asociaciones ARP no verificadas').
control(arp_spoofing,c_arp_spoofing,'Inspección ARP').
category(mitm,attack).
vulnerability(mitm,v_mitm,'Canal sin verificación suficiente').
control(mitm,c_mitm,'Validación de certificados').
category(ransomware,attack).
vulnerability(ransomware,v_ransomware,'Protección y recuperación insuficientes').
control(ransomware,c_ransomware,'Protección endpoint y respaldos').
category(phishing,attack).
vulnerability(phishing,v_phishing,'Verificación de identidad insuficiente').
control(phishing,c_phishing,'Capacitación y MFA').
category(exfiltration,attack).
vulnerability(exfiltration,v_exfiltration,'Control insuficiente de salida').
control(exfiltration,c_exfiltration,'DLP y control de acceso').
category(privilege_escalation,attack).
vulnerability(privilege_escalation,v_privilege_escalation,'Privilegios excesivos').
control(privilege_escalation,c_privilege_escalation,'Mínimo privilegio y auditoría').
category(backdoor,attack).
vulnerability(backdoor,v_backdoor,'Persistencia sin control').
control(backdoor,c_backdoor,'Control de aplicaciones y servicios').
category(unauthorized_access,attack).
vulnerability(unauthorized_access,v_unauthorized_access,'Acceso insuficientemente protegido').
control(unauthorized_access,c_unauthorized_access,'MFA y control de sesiones').
category(dns_spoofing,attack).
vulnerability(dns_spoofing,v_dns_spoofing,'Resolución DNS sin validación').
control(dns_spoofing,c_dns_spoofing,'Resolutores confiables y DNSSEC').

% Explicaciones legibles para las reglas.
rule_note(r01,'exploración por patrón de conexiones').
rule_note(r02,'exploración corroborada por una alerta IDS').
rule_note(r03,'intentos repetidos desde un origen').
rule_note(r04,'intentos repetidos corroborados por IDS').
rule_note(r05,'saturación con un origen dominante').
rule_note(r06,'saturación con múltiples orígenes').
rule_note(r07,'manipulación de consultas corroborada por errores').
rule_note(r08,'entrada SQL sospechosa corroborada por IDS').
rule_note(r09,'contenido activo no confiable observado').
rule_note(r10,'entrada de script corroborada por IDS').
rule_note(r11,'asociación IP-MAC alterada con respuestas ARP anómalas').
rule_note(r12,'anomalía ARP corroborada por IDS').
rule_note(r13,'identidad del canal inesperada con indicios de interceptación').
rule_note(r14,'ruta alterada con indicios de interceptación').
rule_note(r15,'cifrado masivo con nota de rescate').
rule_note(r16,'cifrado inesperado corroborado por alerta').
rule_note(r17,'suplantación que solicita credenciales con enlace sospechoso').
rule_note(r18,'enlace sospechoso corroborado por alerta').
rule_note(r19,'transferencia sensible a destino no autorizado').
rule_note(r20,'transferencia anómala corroborada por alerta DLP').
rule_note(r21,'cambio de privilegios no autorizado').
rule_note(r22,'cuenta administrativa nueva sin autorización').
rule_note(r23,'servicio desconocido sin autorización').
rule_note(r24,'persistencia no autorizada sin exigir servicio nuevo').
rule_note(r25,'autenticación exitosa no autorizada').
rule_note(r26,'autenticación anómala con evidencia de sesión robada').
rule_note(r27,'resolución DNS inconsistente con redirección').
rule_note(r28,'resolución inconsistente corroborada por IDS').
rule_note(r29,'Ejecución sospechosa corroborada por una alerta de malware').
rule_note(r30,'Credenciales débiles sin MFA').
rule_note(r31,'Red WiFi débil con acceso no confiable').
rule_note(r32,'Presión para eludir verificaciones').
rule_note(r33,'Parche pendiente en activo expuesto').
rule_note(r34,'Datos importantes sin respaldo recuperable').
rule_note(r35,'Cuenta sensible sin autenticación multifactor').
rule_note(r36,'Servicio innecesario expuesto por firewall').
rule_note(r37,'Acceso a datos sensibles comprobado').
rule_note(r38,'Servicio remoto interno pendiente de revisión').

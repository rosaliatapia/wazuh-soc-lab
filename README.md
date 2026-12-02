# Laboratorio SOC con Wazuh (SIEM/XDR)

Laboratorio práctico de **Security Operations Center (SOC) Nivel 1** construido en casa: despliegue de Wazuh, monitoreo de un endpoint Windows, detección de amenazas, regla personalizada con IoC, análisis de phishing, gestión de tickets e informe de traspaso de turno.

**Autora:** Rosalía Violeta Tapia Laime – Estudiante de Ingeniería en Ciberseguridad (SENATI), por egresar en diciembre de 2026
**Fecha:** Diciembre 2026

---

## Objetivo

Simular el trabajo diario de un **Analista SOC N1**:

1. Monitorear alertas en un SIEM.
2. Clasificar severidad y distinguir **falsos positivos** de amenazas reales.
3. Investigar indicadores de compromiso (**IoC**).
4. Documentar cada caso en **tickets** con mapeo **MITRE ATT&CK**.
5. **Escalar** a N2 cuando corresponde y entregar un **traspaso de turno**.

---

## Arquitectura

```
┌──────────────────────────────┐        ┌──────────────────────────────┐
│  Laptop Windows 11 (host)    │        │  VM Wazuh 4.14.11 (OVA)      │
│  Agente Wazuh (ID 001)       │ ─────► │  Amazon Linux 2023           │
│  - Security Event Log        │  red   │  - Wazuh Manager             │
│  - Microsoft Defender log    │ host-  │  - Wazuh Indexer             │
│  - FIM en C:\LabMalware      │  only  │  - Wazuh Dashboard           │
└──────────────────────────────┘        └──────────────────────────────┘
```

| Componente | Detalle |
|---|---|
| Virtualización | Oracle VirtualBox, red **Host-only** |
| SIEM/XDR | Wazuh 4.14.11 (OVA oficial) |
| Recursos VM | 4 GB RAM, 4 vCPU (laptop host de 8 GB) |
| Endpoint | Windows 11 con agente Wazuh |
| Herramientas de análisis | VirusTotal, AbuseIPDB, cabeceras de correo (SPF/DKIM/DMARC) |

---

## Despliegue y troubleshooting

La laptop tiene solo 8 GB de RAM, así que el despliegue requirió ajustes reales de administración Linux por **SSH**:

| Problema | Causa | Solución |
|---|---|---|
| El manager no iniciaba (timeout, daemons caídos) | El indexer reservaba ~2 GB de heap en una VM de 4 GB | Reducir heap a 1 GB en `/etc/wazuh-indexer/jvm.options` (`-Xms1g` / `-Xmx1g`) |
| Falta de memoria | Sin swap | Crear swapfile de 2 GB y registrarlo en `/etc/fstab` |
| API offline tras reinicio | Servicios no levantaban solos | `sudo /var/ossec/bin/wazuh-control start` |
| Servicio del agente no iniciaba | Nombre de servicio incorrecto | `Get-Service *wazuh*` → `NET START WazuhSvc` |
| Error de E/S en la VM | Disco externo USB se desconectaba | Puerto USB 3.0 y desactivar suspensión selectiva de USB |

Verificación del agente:

```bash
sudo /var/ossec/bin/agent_control -l
# ID: 001, Name: laptop-rosalia, Active
```

---

## Casos simulados

### Caso 1 – Fuerza bruta (evento 4625)

- **Acción:** intento de inicio de sesión con un usuario inexistente.
- **Alerta:** regla **60122**, nivel 5 – *Logon Failure - Unknown user or bad password*.
- **Evidencia:** usuario `atacante`, logonType 3, **subStatus `0xc0000064`** (el usuario no existe).
- **Decisión:** Falso positivo (un solo intento, sin acceso exitoso). Si fuera real y repetitivo: escalar a N2 y bloquear la IP.
- **MITRE:** T1110 Brute Force.
- **Observación:** Wazuh mapeó la regla a T1531; el mapeo correcto para este patrón es T1110.

### Caso 2 – Malware detectado por hash (IoC) – regla personalizada

- **Acción:** se creó un archivo de prueba inofensivo (`factura_falsa.exe`) en una carpeta monitoreada en tiempo real.
- **Detección:** File Integrity Monitoring (FIM) calculó su hash MD5 y lo comparó con una **lista CDB de IoC**.
- **Alerta:** regla personalizada **100100**, nivel **13**.
- **Decisión:** Escalar a N2. Acción recomendada: aislar el equipo y eliminar el archivo.
- **MITRE:** T1204.002 Malicious File.

### Caso 3 – Escalada de privilegios (eventos 4720 y 4732)

- **Acción:** creación de la cuenta `prueba_soc` y su incorporación al grupo Administradores.
- **Alertas:** 4720 (cuenta creada) y 4732 (agregada a grupo), regla **60154**, nivel 12.
- **Análisis:** la cuenta fue elevada a Administradores **en 7 segundos**. Correlación por **SID** y **Logon ID**: patrón de persistencia y escalada de privilegios.
- **Decisión:** Escalar a N2. Cuenta eliminada.
- **MITRE:** T1136 Create Account / T1098 Account Manipulation.

### Caso 4 – Correo sospechoso (posible phishing)

- **Asunto:** "Quedan menos de 24 horas".
- **Análisis de cabeceras:** SPF, DKIM y DMARC en **PASS**; IP del remitente perteneciente a Mailgun.
- **Reputación:** VirusTotal 0/92, AbuseIPDB 0 %.
- **Decisión:** Falso positivo (correo de marketing legítimo). No se escala.
- **MITRE:** T1566 Phishing (descartado).

---

## Regla personalizada (IoC por hash)

**1. Lista de IoC** – `/var/ossec/etc/lists/malware-hashes`

```
f10c0b821b72ffe901a43b6d53e1035e:malware_prueba_rosalia
```

**2. Registrar la lista** – `/var/ossec/etc/ossec.conf` (dentro de `<ruleset>`)

```xml
<list>etc/lists/malware-hashes</list>
```

**3. Regla** – `/var/ossec/etc/rules/local_rules.xml`

```xml
<group name="local,malware,">
  <rule id="100100" level="13">
    <if_sid>554, 550</if_sid>
    <list field="md5" lookup="match_key">etc/lists/malware-hashes</list>
    <description>Malware conocido detectado por hash (IoC): $(file)</description>
    <mitre><id>T1204.002</id></mitre>
  </rule>
</group>
```

- `554` = archivo nuevo detectado por FIM · `550` = archivo modificado.
- Si el MD5 del archivo está en la lista, se genera una alerta de severidad alta.

**4. Configuración del agente Windows** – `ossec.conf` del agente

```xml
<!-- FIM en tiempo real sobre la carpeta de pruebas -->
<syscheck>
  <directories realtime="yes" check_all="yes">C:\LabMalware</directories>
</syscheck>

<!-- Registro operativo de Microsoft Defender -->
<localfile>
  <location>Microsoft-Windows-Windows Defender/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
```

> El archivo de prueba es un texto inofensivo renombrado como `.exe`. No se usó malware real.

---

## Registro de tickets

| ID | Alerta | Severidad | Decisión | Regla | MITRE |
|---|---|---|---|---|---|
| SOC-0001 | Logon Failure (4625) | Baja | Falso positivo | 60122 | T1110 |
| SOC-0002 | Malware por hash (IoC) | Alta | Escalar a N2 | 100100 | T1204.002 |
| SOC-0003 | Cuenta creada y agregada a Administradores (4720/4732) | Alta | Escalar a N2 | 60154 | T1136 / T1098 |
| SOC-0004 | Correo sospechoso (phishing) | Baja | Falso positivo | — | T1566 (descartado) |

📄 Detalle completo: [`docs/Tickets_SOC_Rosalia.pdf`](docs/Tickets_SOC_Rosalia.pdf)

---

## Informe de traspaso de turno

| Campo | Valor |
|---|---|
| Turno | 01/12/2026, 18:30 – 19:30 |
| Alertas revisadas | 4 |
| Falsos positivos | 2 (SOC-0001, SOC-0004) |
| Escalados a N2 | 2 (SOC-0002, SOC-0003) |
| Casos abiertos | 0 |
| Pendientes | Vigilar nuevos 4720/4732 y 4625 repetidos; confirmar que no reaparezca el hash IoC; verificar que el manager siga activo |
| Mejoras | Ajustar mapeo MITRE de la regla 60122 a T1110; crear regla de correlación para múltiples 4625 en poco tiempo |

---

## Capturas

| Descripción | Imagen |
|---|---|
| Dashboard con agente activo | ![Agente activo](capturas/01-agente-activo.png) |
| Alerta 4625 – fuerza bruta | ![4625](capturas/02-alerta-4625.png) |
| Alerta regla 100100 – malware por hash | ![100100](capturas/03-alerta-100100.png) |
| Alertas 4720/4732 – escalada de privilegios | ![4720](capturas/04-alerta-4720-4732.png) |
| Análisis de correo (SPF/DKIM/DMARC) | ![Phishing](capturas/05-phishing.png) |

---

## Habilidades aplicadas

`SIEM` · `Wazuh` · `EDR/XDR` · `Microsoft Defender` · `File Integrity Monitoring` · `Reglas de detección` · `Listas CDB / IoC` · `Triaje de alertas` · `Correlación de eventos` · `MITRE ATT&CK` · `Análisis de phishing` · `SPF/DKIM/DMARC` · `VirusTotal` · `AbuseIPDB` · `Gestión de tickets` · `Traspaso de turno` · `Linux` · `SSH` · `VirtualBox`

---

## Próximos pasos

- [ ] Regla de correlación para fuerza bruta (varios 4625 en pocos minutos).
- [ ] Integrar Sysmon para mayor visibilidad del endpoint.
- [ ] Agregar un endpoint Linux y simular ataques desde Kali.
- [ ] Respuesta activa: bloqueo automático de IP tras fuerza bruta.

---

## Contacto

📧 tlvioletta6@gmail.com · 📍 Huancayo, Perú

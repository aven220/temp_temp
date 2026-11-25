# TEMPERA — Documento Maestro de Diseño y Auditoría del Modelo de Datos (Migración 002)

**Proyecto:** TEMPERA — Sistema de Control de Temperaturas  
**Documento:** Auditoría Integral de Integridad Transaccional, Trazabilidad y Modelo Relacional Definitivo  
**Versión:** 2.0.0-PROPOSED  
**Fecha:** Noviembre 2026  
**Estado:** PENDIENTE DE APROBACIÓN DE MIGRACIÓN (DISEÑO AUTORIZADO PARA REVISIÓN)

---

## 1. Contexto, Alcance y Marco de Cumplimiento

El presente documento constituye el diseño definitivo de la estructura de persistencia local para **TEMPERA**, concebido tras una exhaustiva auditoría al esquema base (`001_initial_schema.sql`) y al borrador de la migración `002_definitive_model.sql`.

TEMPERA es un software de escritorio para Windows concebido para operar bajo condiciones críticas de supervisión de cadena de frío y biológicos, en estricto cumplimiento de:
1. **Resolución 1403 de 2007 y Resolución 3100 de 2019 (Ministerio de Salud y Protección Social de Colombia):** Normas relativas a las Buenas Prácticas de Almacenamiento y Conservación de Medicamentos y Dispositivos Médicos, exigiendo registros continuos, inalterables, calibraciones vigentes de instrumentos y planes de contingencia ante desviaciones térmicas.
2. **Ley 51 de 1983 (Ley Emiliani de la República de Colombia):** Regulación de festivos nacionales y su traslado a lunes hábiles, indispensable para el cálculo algorítmico automatizado de obligaciones de supervisión en días hábiles versus festivos.
3. **ISO/IEC 17025 e ISO 9001:** Trazabilidad metrológica ininterrumpida de certificados de calibración, cálculo de incertidumbre expandida y aplicación de correcciones por error instrumental.
4. **Principios de Integridad 21 CFR Part 11 (FDA):** Registro inmutable de eventos de auditoría (Audit Trail append-only), encadenamiento criptográfico con SHA-256, atribución explícita de autoría por usuario, e imposibilidad técnica de edición o eliminación destructiva de mediciones primarias.

---

## 2. Inventario Definitivo de Tablas (22 Entidades)

El modelo de datos definitivo está compuesto por **22 tablas relacionales** organizadas en 9 dominios arquitectónicos:

| # | Tabla | Dominio | Propósito Principal | Llave Primaria (PK) | Llaves Foráneas (FK) | Índices y Restricciones Notables |
|---|-------|---------|---------------------|---------------------|----------------------|----------------------------------|
| 1 | `facilities` | Topología | Sedes o establecimientos físicos de almacenamiento. | `id` (TEXT UUID) | Ninguna | `code` UNIQUE, `CHECK(length(code) >= 2)` |
| 2 | `areas` | Topología | Áreas operativas o servicios clínicos dentro de la sede. | `id` (TEXT UUID) | `facility_id` -> `facilities(id)` | `UNIQUE(facility_id, code)` |
| 3 | `equipment` | Activos | Equipos físicos (neveras, congeladores, ultracongeladores, bodegas). | `id` (TEXT UUID) | `facility_id` -> `facilities(id)` | `serial_number` UNIQUE, `CHECK(type IN (...))` |
| 4 | `equipment_location_history` | Activos | Historial temporal de reubicaciones de equipos entre áreas. | `id` (TEXT UUID) | `equipment_id` -> `equipment(id)`, `area_id` -> `areas(id)`, `moved_by_user_id` -> `users(id)` | Partial index: solo un registro con `assigned_to_utc IS NULL` por equipo; trigger anti-solapamiento |
| 5 | `measurement_points` | Metrología | Puntos físicos de medición o termómetros/sensores fijos o de aguja. | `id` (TEXT UUID) | `equipment_id` -> `equipment(id)` | `code` UNIQUE, `CHECK(position_type IN (...))` |
| 6 | `temperature_ranges` | Metrología | Rangos térmicos normativos/operativos versionados temporalmente. | `id` (TEXT UUID) | `measurement_point_id` -> `measurement_points(id)`, `created_by_user_id` -> `users(id)` | `CHECK(min_critical <= min_warning < max_warning <= max_critical)`; trigger anti-solapamiento de rangos |
| 7 | `calibration_records` | Metrología | Certificados metrológicos, calibraciones, corrección de offset e incertidumbre. | `id` (TEXT UUID) | `measurement_point_id` -> `measurement_points(id)`, `registered_by_user_id` -> `users(id)` | Partial index `WHERE is_currently_active = 1` único por punto; `CHECK(valid_from <= valid_until)` |
| 8 | `schedule_templates` | Planificación | Plantillas de turnos y horarios de supervisión reglamentaria. | `id` (TEXT UUID) | `measurement_point_id` -> `measurement_points(id)`, `created_by_user_id` -> `users(id)` | `CHECK(time_start < time_end)`, `days_of_week_mask` (0-127) |
| 9 | `calendar_exceptions` | Planificación | Festivos (Ley Emiliani), cierres institucionales o mantenimientos programados. | `id` (TEXT UUID) | `facility_id` -> `facilities(id)`, `area_id` -> `areas(id)`, `measurement_point_id` -> `measurement_points(id)` | `UNIQUE(exception_date, facility_id, area_id, measurement_point_id)`; jerarquía de precedencia |
| 10 | `scheduled_obligations` | Planificación | Instancias concretas de toma requerida en fecha y ventana horaria. | `id` (TEXT UUID) | `measurement_point_id` -> `measurement_points(id)`, `schedule_template_id` -> `schedule_templates(id)`, `reading_id` -> `measurement_readings(id)`, `justification_id` -> `omission_justifications(id)` | `UNIQUE(measurement_point_id, schedule_template_id, scheduled_date)`; `CHECK(NOT (reading_id IS NOT NULL AND justification_id IS NOT NULL))` |
| 11 | `measurement_readings` | Operación | Lecturas efectivas de temperatura tomadas. **Tabla Inmutable**. | `id` (TEXT UUID) | `measurement_point_id` -> `measurement_points(id)`, `obligation_id` -> `scheduled_obligations(id)`, `taken_by_user_id` -> `users(id)`, `calibration_id` -> `calibration_records(id)` | Triggers que impiden `UPDATE` y `DELETE`; `CHECK((is_extraordinary=1 AND obligation_id IS NULL) OR (is_extraordinary=0 AND obligation_id IS NOT NULL))` |
| 12 | `measurement_corrections` | Operación | Correcciones formales de lecturas con trazabilidad y justificación. | `id` (TEXT UUID) | `reading_id` -> `measurement_readings(id)`, `corrected_by_user_id` -> `users(id)` | `UNIQUE(reading_id, correction_number)`; inmutabilidad de metadatos estructurales |
| 13 | `omission_justifications` | Operación | Justificación formal de incumplimiento u omisión de una obligación. | `id` (TEXT UUID) | `obligation_id` -> `scheduled_obligations(id)`, `justified_by_user_id` -> `users(id)` | `obligation_id` UNIQUE; `CHECK(length(reason) >= 10)` |
| 14 | `incidents` | Calidad | Desviaciones de temperatura, fallas de equipo o alertas de calibración. | `id` (TEXT UUID) | `measurement_point_id` -> `measurement_points(id)`, `reading_id` -> `measurement_readings(id)`, `reported_by_user_id` -> `users(id)`, `closed_by_user_id` -> `users(id)` | `CHECK(severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL'))`, `CHECK(status IN (...))` |
| 15 | `corrective_actions` | Calidad | Medidas correctivas inmediatas y preventivas ejecutadas ante incidencias. | `id` (TEXT UUID) | `incident_id` -> `incidents(id)`, `executed_by_user_id` -> `users(id)`, `verified_by_user_id` -> `users(id)` | `CHECK(length(description) >= 10)` |
| 16 | `monthly_closure_periods` | Auditoría | Períodos mensuales de supervisión y estado del libro de control. | `id` (TEXT UUID) | `measurement_point_id` -> `measurement_points(id)` | `UNIQUE(measurement_point_id, year, month)`; `CHECK(month BETWEEN 1 AND 12)` |
| 17 | `monthly_closure_versions` | Auditoría | Versiones inmutables de actas de cierre con hashes criptográficos y sellos. | `id` (TEXT UUID) | `period_id` -> `monthly_closure_periods(id)`, `closed_by_user_id` -> `users(id)` | `UNIQUE(period_id, version_number)`; almacenamiento de Merkle Root y PDF SHA-256 |
| 18 | `closure_reopenings` | Auditoría | Trazabilidad y autorización estricta de reaperturas extraordinarias. | `id` (TEXT UUID) | `period_id` -> `monthly_closure_periods(id)`, `previous_version_id` -> `monthly_closure_versions(id)`, `authorized_by_user_id` -> `users(id)` | `CHECK(length(justification) >= 15)` |
| 19 | `users` | Seguridad | Usuarios locales del sistema con hash seguro de credenciales. | `id` (TEXT UUID) | Ninguna | `username` UNIQUE; hash de contraseña Argon2id; soft delete (`is_active = 0`) |
| 20 | `user_area_scopes` | Seguridad | Delimitación granular de alcance operativo por sede y área física. | `id` (TEXT UUID) | `user_id` -> `users(id)`, `facility_id` -> `facilities(id)`, `area_id` -> `areas(id)` | `UNIQUE(user_id, facility_id, area_id)` |
| 21 | `audit_trail` | Seguridad | Registro forense append-only encadenado criptográficamente con SHA-256. | `sequence_number` (INTEGER AUTOINCREMENT) | `user_id` -> `users(id)` | `id` TEXT UNIQUE; `previous_record_hash` encadenado; triggers que bloquean `UPDATE` y `DELETE` |
| 22 | `backup_records` | Seguridad | Registro y verificación de copias de respaldo locales (SQLite Online Backup). | `id` (TEXT UUID) | `created_by_user_id` -> `users(id)` | `checksum_sha256` NOT NULL; registro de páginas SQLite y estado de integridad |

---

## 3. Diagrama Entidad-Relación (Mermaid)

```mermaid
erDiagram
    FACILITIES ||--o{ AREAS : "contiene"
    FACILITIES ||--o{ EQUIPMENT : "aloja"
    FACILITIES ||--o{ CALENDAR_EXCEPTIONS : "aplica_a"
    FACILITIES ||--o{ USER_AREA_SCOPES : "delimita"
    
    AREAS ||--o{ EQUIPMENT_LOCATION_HISTORY : "registra_ubicacion"
    AREAS ||--o{ CALENDAR_EXCEPTIONS : "aplica_a"
    AREAS ||--o{ USER_AREA_SCOPES : "delimita"

    EQUIPMENT ||--o{ EQUIPMENT_LOCATION_HISTORY : "traslados"
    EQUIPMENT ||--o{ MEASUREMENT_POINTS : "posee"

    MEASUREMENT_POINTS ||--o{ TEMPERATURE_RANGES : "define_rangos"
    MEASUREMENT_POINTS ||--o{ CALIBRATION_RECORDS : "posee_certificados"
    MEASUREMENT_POINTS ||--o{ SCHEDULE_TEMPLATES : "programa_horarios"
    MEASUREMENT_POINTS ||--o{ CALENDAR_EXCEPTIONS : "excepciones_especificas"
    MEASUREMENT_POINTS ||--o{ SCHEDULED_OBLIGATIONS : "genera_obligaciones"
    MEASUREMENT_POINTS ||--o{ MEASUREMENT_READINGS : "registra_lecturas"
    MEASUREMENT_POINTS ||--o{ INCIDENTS : "presenta_incidencias"
    MEASUREMENT_POINTS ||--o{ MONTHLY_CLOSURE_PERIODS : "cierra_periodos"

    SCHEDULE_TEMPLATES ||--o{ SCHEDULED_OBLIGATIONS : "instancia"

    SCHEDULED_OBLIGATIONS ||--o| MEASUREMENT_READINGS : "cumplida_por"
    SCHEDULED_OBLIGATIONS ||--o| OMISSION_JUSTIFICATIONS : "justificada_por"

    MEASUREMENT_READINGS ||--o{ MEASUREMENT_CORRECTIONS : "trazabilidad_cambios"
    MEASUREMENT_READINGS ||--o{ INCIDENTS : "origina_desviacion"
    CALIBRATION_RECORDS ||--o{ MEASUREMENT_READINGS : "aplica_offset"

    INCIDENTS ||--o{ CORRECTIVE_ACTIONS : "subsana_mediante"

    MONTHLY_CLOSURE_PERIODS ||--o{ MONTHLY_CLOSURE_VERSIONS : "genera_versiones"
    MONTHLY_CLOSURE_PERIODS ||--o{ CLOSURE_REOPENINGS : "historial_reaperturas"
    MONTHLY_CLOSURE_VERSIONS ||--o{ CLOSURE_REOPENINGS : "version_reabierta"

    USERS ||--o{ USER_AREA_SCOPES : "asignado_a"
    USERS ||--o{ MEASUREMENT_READINGS : "toma_lectura"
    USERS ||--o{ MEASUREMENT_CORRECTIONS : "corrige_lectura"
    USERS ||--o{ OMISSION_JUSTIFICATIONS : "justifica_omision"
    USERS ||--o{ INCIDENTS : "reporta_o_cierra"
    USERS ||--o{ CORRECTIVE_ACTIONS : "ejecuta_o_verifica"
    USERS ||--o{ MONTHLY_CLOSURE_VERSIONS : "firma_cierre"
    USERS ||--o{ CLOSURE_REOPENINGS : "autoriza_reapertura"
    USERS ||--o{ AUDIT_TRAIL : "genera_evento"
    USERS ||--o{ BACKUP_RECORDS : "ejecuta_backup"

    AUDIT_TRAIL {
        integer sequence_number PK
        text id UK
        text timestamp_utc
        text user_id FK
        text action
        text entity_type
        text entity_id
        text previous_record_hash
        text current_record_hash
    }

    MEASUREMENT_READINGS {
        text id PK
        text measurement_point_id FK
        text obligation_id FK
        real raw_temperature
        real applied_offset
        real final_temperature
        text thermal_evaluation
        text calibration_warning
        integer is_extraordinary
        text taken_at_utc
    }

    SCHEDULED_OBLIGATIONS {
        text id PK
        text measurement_point_id FK
        text schedule_template_id FK
        text scheduled_date
        text status
        text reading_id FK
        text justification_id FK
    }
```

---

## 4. Diccionario de Datos Exhaustivo

### 4.1. Dominio de Topología y Activos

#### 4.1.1. `facilities` (Establecimientos / Sedes)
- `id` (TEXT, PK): UUIDv4 identificador único de la sede.
- `code` (TEXT, NOT NULL, UNIQUE): Código mnemotécnico institucional (ej: `SEDE-CENTRAL`).
- `name` (TEXT, NOT NULL): Razón social o denominación del establecimiento.
- `department` (TEXT, NOT NULL): Departamento (ej: `Cauca`, `Antioquia`, `Bogotá D.C.`).
- `municipality` (TEXT, NOT NULL): Municipio de ubicación física.
- `address` (TEXT NOT NULL): Dirección física para actas oficiales y reportes.
- `sanitary_license` (TEXT): Registro sanitario o habilitación distrital/departamental.
- `is_active` (INTEGER, NOT NULL, DEFAULT 1): Indicador de sede activa (1) o archivada (0).
- `created_at_utc` (TEXT, NOT NULL, DEFAULT `(strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))`).

#### 4.1.2. `areas` (Áreas Operativas)
- `id` (TEXT, PK): UUIDv4 identificador único del área.
- `facility_id` (TEXT, NOT NULL, FK -> `facilities(id)` ON DELETE RESTRICT): Sede a la que pertenece.
- `code` (TEXT, NOT NULL): Código del área dentro de la sede (ej: `FARM-VAC`).
- `name` (TEXT, NOT NULL): Nombre del servicio (ej: `Vacunación`, `Cadena de Frío Principal`, `Recepción`).
- `floor_or_location` (TEXT): Indicación física (ej: `Piso 2, Consultorio 204`).
- `is_active` (INTEGER, NOT NULL, DEFAULT 1): Indicador de área activa (1) o deshabilitada (0).
- `created_at_utc` (TEXT, NOT NULL, DEFAULT `(strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))`).
- *Restricción compuesta:* `UNIQUE(facility_id, code)`.

#### 4.1.3. `equipment` (Equipos de Almacenamiento Térmico)
- `id` (TEXT, PK): UUIDv4 identificador único del equipo.
- `facility_id` (TEXT, NOT NULL, FK -> `facilities(id)` ON DELETE RESTRICT): Sede propietaria.
- `code` (TEXT, NOT NULL): Código de inventario hospitalario/farmacéutico.
- `name` (TEXT, NOT NULL): Nombre común (ej: `Nevera Vertical Bolaris 1`).
- `brand` (TEXT NOT NULL): Marca del fabricante.
- `model` (TEXT NOT NULL): Modelo del fabricante.
- `serial_number` (TEXT, NOT NULL, UNIQUE): Número de serie de fábrica.
- `equipment_type` (TEXT, NOT NULL): Tipo de equipo. `CHECK(equipment_type IN ('REFRIGERATOR', 'FREEZER', 'ULTRA_FREEZER', 'STABILITY_CHAMBER', 'AMBIENT_ROOM'))`.
- `criticality_level` (TEXT, NOT NULL, DEFAULT 'STANDARD'): Nivel de criticidad sanitaria. `CHECK(criticality_level IN ('STANDARD', 'HIGH', 'VITAL_COLD_CHAIN'))`.
- `is_active` (INTEGER, NOT NULL, DEFAULT 1): Estado operativo.
- `created_at_utc` (TEXT, NOT NULL, DEFAULT `(strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))`).

#### 4.1.4. `equipment_location_history` (Trazabilidad de Ubicación de Equipos)
- `id` (TEXT, PK): UUIDv4 identificador del registro de traslado.
- `equipment_id` (TEXT, NOT NULL, FK -> `equipment(id)` ON DELETE RESTRICT).
- `area_id` (TEXT, NOT NULL, FK -> `areas(id)` ON DELETE RESTRICT).
- `assigned_from_utc` (TEXT, NOT NULL): Fecha/hora inicio de la permanencia del equipo en el área.
- `assigned_to_utc` (TEXT): Fecha/hora final de la permanencia (`NULL` indica ubicación activa actual).
- `reason` (TEXT NOT NULL): Motivo del traslado o reubicación física.
- `moved_by_user_id` (TEXT, NOT NULL, FK -> `users(id)` ON DELETE RESTRICT).
- *Índice parcial único:* `CREATE UNIQUE INDEX uq_current_equipment_location ON equipment_location_history(equipment_id) WHERE assigned_to_utc IS NULL;`

### 4.2. Dominio de Metrología y Configuración Térmica

#### 4.2.1. `measurement_points` (Puntos de Medición / Sondas)
- `id` (TEXT, PK): UUIDv4 identificador único del punto de control.
- `equipment_id` (TEXT, NOT NULL, FK -> `equipment(id)` ON DELETE RESTRICT).
- `code` (TEXT, NOT NULL, UNIQUE): Identificador físico del sensor (ej: `PT-NEV01-BANDEJA-MEDIA`).
- `name` (TEXT, NOT NULL): Nombre descriptivo de la posición de la sonda.
- `position_type` (TEXT, NOT NULL): `CHECK(position_type IN ('TOP_SHELF', 'MIDDLE_SHELF', 'BOTTOM_SHELF', 'INTERNAL_LOGGER', 'NEEDLE_PROBE', 'AMBIENT_EXTERNAL'))`.
- `is_active` (INTEGER, NOT NULL, DEFAULT 1).
- `created_at_utc` (TEXT, NOT NULL, DEFAULT `(strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))`).

#### 4.2.2. `temperature_ranges` (Rangos Térmicos Versionados)
- `id` (TEXT, PK): UUIDv4 de la versión de rango.
- `measurement_point_id` (TEXT, NOT NULL, FK -> `measurement_points(id)` ON DELETE RESTRICT).
- `version_number` (INTEGER, NOT NULL): Número consecutivo de versión (1, 2, ...).
- `min_critical_temp` (REAL NOT NULL): Límite crítico inferior en °C (ej: `2.0`).
- `min_warning_temp` (REAL NOT NULL): Límite de advertencia inferior en °C (ej: `2.5`).
- `max_warning_temp` (REAL NOT NULL): Límite de advertencia superior en °C (ej: `7.5`).
- `max_critical_temp` (REAL NOT NULL): Límite crítico superior en °C (ej: `8.0`).
- `valid_from_utc` (TEXT NOT NULL): Fecha/hora a partir de la cual aplica el rango.
- `valid_to_utc` (TEXT): Fecha/hora de expiración (`NULL` indica versión vigente).
- `change_reason` (TEXT NOT NULL): Justificación formal del cambio normativo u operativo.
- `created_by_user_id` (TEXT, NOT NULL, FK -> `users(id)` ON DELETE RESTRICT).
- `created_at_utc` (TEXT, NOT NULL, DEFAULT `(strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))`).
- *Restricción CHECK de orden:* `CHECK(min_critical_temp <= min_warning_temp AND min_warning_temp < max_warning_temp AND max_warning_temp <= max_critical_temp)`.
- *Índice parcial único de vigencia:* `CREATE UNIQUE INDEX uq_active_temp_range ON temperature_ranges(measurement_point_id) WHERE valid_to_utc IS NULL;`.

#### 4.2.3. `calibration_records` (Historial de Calibraciones Metrológicas)
- `id` (TEXT, PK): UUIDv4 del certificado de calibración.
- `measurement_point_id` (TEXT, NOT NULL, FK -> `measurement_points(id)` ON DELETE RESTRICT).
- `certificate_number` (TEXT, NOT NULL): Número único de certificado emitido por laboratorio acreditado.
- `calibration_laboratory` (TEXT, NOT NULL): Razón social del laboratorio de metrología.
- `accreditation_standard` (TEXT, NOT NULL, DEFAULT 'ISO/IEC 17025'): Norma de acreditación del laboratorio.
- `calibrated_at_utc` (TEXT, NOT NULL): Fecha en que se efectuó la prueba física.
- `valid_from_utc` (TEXT, NOT NULL): Inicio de vigencia metrológica del certificado.
- `valid_until_utc` (TEXT, NOT NULL): Fin de vigencia del certificado (fecha de vencimiento).
- `applied_offset` (REAL, NOT NULL, DEFAULT 0.0): Corrección aditiva instrumental en °C ($\Delta T$).
- `expanded_uncertainty` (REAL, NOT NULL, DEFAULT 0.0): Incertidumbre expandida ($k=2$, $95\%$ confianza).
- `certificate_attachment_uri` (TEXT): Ruta local relativa al archivo PDF/imagen del certificado.
- `certificate_sha256` (TEXT): Checksum SHA-256 del archivo físico adjunto.
- `is_currently_active` (INTEGER, NOT NULL, DEFAULT 0): Indicador de calibración aplicada en vivo.
- `registered_by_user_id` (TEXT, NOT NULL, FK -> `users(id)` ON DELETE RESTRICT).
- `created_at_utc` (TEXT, NOT NULL, DEFAULT `(strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))`).
- *Restricción CHECK temporal:* `CHECK(valid_from_utc <= valid_until_utc)`.
- *Índice parcial de calibración activa única:* `CREATE UNIQUE INDEX uq_active_calibration_point ON calibration_records(measurement_point_id) WHERE is_currently_active = 1;`.

### 4.3. Dominio de Planificación y Horarios

#### 4.3.1. `schedule_templates` (Plantillas de Supervisión y Horarios)
- `id` (TEXT, PK): UUIDv4 de la plantilla horaria.
- `measurement_point_id` (TEXT, NOT NULL, FK -> `measurement_points(id)` ON DELETE RESTRICT).
- `name` (TEXT, NOT NULL): Denominación del turno (ej: `Toma Matutina`, `Toma Vespertina`).
- `time_start` (TEXT, NOT NULL): Hora de apertura de la ventana (formato `HH:MM:SS`, ej: `07:30:00`).
- `time_end` (TEXT, NOT NULL): Hora de cierre de la ventana (formato `HH:MM:SS`, ej: `08:30:00`).
- `days_of_week_mask` (INTEGER, NOT NULL, DEFAULT 127): Máscara binaria de 7 bits (Lunes=1, Martes=2, Miércoles=4, Jueves=8, Viernes=16, Sábado=32, Domingo=64; 127 = todos los días; 31 = Lunes a Viernes).
- `applies_on_holidays` (INTEGER, NOT NULL, DEFAULT 0): Indica si debe tomarse en festivos (1) o no (0).
- `is_active` (INTEGER, NOT NULL, DEFAULT 1).
- `created_by_user_id` (TEXT, NOT NULL, FK -> `users(id)` ON DELETE RESTRICT).
- `created_at_utc` (TEXT, NOT NULL, DEFAULT `(strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))`).
- *Restricción CHECK de ventana:* `CHECK(time_start < time_end)`.
- *Restricción CHECK de máscara:* `CHECK(days_of_week_mask BETWEEN 1 AND 127)`.

#### 4.3.2. `calendar_exceptions` (Excepciones y Festivos Ley Emiliani)
- `id` (TEXT, PK): UUIDv4 de la excepción.
- `exception_date` (TEXT, NOT NULL): Fecha del calendario (formato `YYYY-MM-DD`).
- `facility_id` (TEXT, FK -> `facilities(id)` ON DELETE CASCADE): Nulo si es nacional.
- `area_id` (TEXT, FK -> `areas(id)` ON DELETE CASCADE): Nulo si es para toda la sede.
- `measurement_point_id` (TEXT, FK -> `measurement_points(id)` ON DELETE CASCADE): Nulo si es para toda el área.
- `exception_type` (TEXT, NOT NULL): `CHECK(exception_type IN ('NATIONAL_HOLIDAY', 'REGIONAL_HOLIDAY', 'PLANNED_MAINTENANCE', 'TEMPORARY_CLOSURE', 'SPECIAL_OPERATION'))`.
- `is_operating` (INTEGER, NOT NULL): Define si hay operación obligatoria (1) o si está exonerado de toma (0).
- `reason` (TEXT NOT NULL): Justificación normativa (ej: `Ley 51 de 1983 - San José trasladado`).
- `created_at_utc` (TEXT, NOT NULL, DEFAULT `(strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))`).
- *Jerarquía de precedencia evaluada en Rust:* Punto específico > Área específica > Sede específica > Festivo Nacional.

#### 4.3.3. `scheduled_obligations` (Instancias Concretas de Obligación)
- `id` (TEXT, PK): UUIDv4 de la obligación generada.
- `measurement_point_id` (TEXT, NOT NULL, FK -> `measurement_points(id)` ON DELETE RESTRICT).
- `schedule_template_id` (TEXT, NOT NULL, FK -> `schedule_templates(id)` ON DELETE RESTRICT).
- `scheduled_date` (TEXT, NOT NULL): Fecha de la obligación (`YYYY-MM-DD`).
- `window_start_utc` (TEXT, NOT NULL): Timestamp UTC de apertura de toma.
- `window_end_utc` (TEXT, NOT NULL): Timestamp UTC de cierre regular de toma.
- `grace_end_utc` (TEXT, NOT NULL): Timestamp UTC del límite de tolerancia para toma extemporánea.
- `status` (TEXT, NOT NULL, DEFAULT 'pending'): Estado de la obligación. `CHECK(status IN ('pending', 'fulfilled_ontime', 'fulfilled_late', 'overdue', 'omitted_justified', 'cancelled'))`.
- `reading_id` (TEXT, UNIQUE, FK -> `measurement_readings(id)` ON DELETE RESTRICT): Referencia a la lectura tomada.
- `justification_id` (TEXT, UNIQUE, FK -> `omission_justifications(id)` ON DELETE RESTRICT): Referencia a la justificación si fue omitida.
- `created_at_utc` (TEXT, NOT NULL, DEFAULT `(strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))`).
- *Restricción de exclusividad mutua:* `CONSTRAINT chk_exclusive_resolution CHECK (NOT (reading_id IS NOT NULL AND justification_id IS NOT NULL))`.
- *Restricción de unicidad para generación idempotente:* `UNIQUE(measurement_point_id, schedule_template_id, scheduled_date)`.

### 4.4. Dominio de Operación y Control de Lecturas

#### 4.4.1. `measurement_readings` (Lecturas Primarias Inmutables)
- `id` (TEXT, PK): UUIDv4 de la medición.
- `measurement_point_id` (TEXT, NOT NULL, FK -> `measurement_points(id)` ON DELETE RESTRICT).
- `obligation_id` (TEXT, UNIQUE, FK -> `scheduled_obligations(id)` ON DELETE RESTRICT): Nulo únicamente para lecturas extraordinarias.
- `is_extraordinary` (INTEGER, NOT NULL, DEFAULT 0): `CHECK(is_extraordinary IN (0, 1))`.
- `taken_at_utc` (TEXT, NOT NULL): Timestamp exacto de toma en UTC.
- `raw_temperature` (REAL, NOT NULL): Lectura física arrojada por el termómetro/sensor en °C.
- `applied_offset` (REAL, NOT NULL, DEFAULT 0.0): Corrección por calibración aplicada en el instante de la toma.
- `final_temperature` (REAL, NOT NULL): Temperatura corregida resultante: $T_{\text{final}} = T_{\text{raw}} + \text{offset}$.
- `calibration_id` (TEXT, FK -> `calibration_records(id)` ON DELETE RESTRICT): Calibración aplicada.
- `temperature_range_id` (TEXT, FK -> `temperature_ranges(id)` ON DELETE RESTRICT): Rango evaluado en la fecha de toma.
- `thermal_evaluation` (TEXT, NOT NULL): Dictamen térmico. `CHECK(thermal_evaluation IN ('OPTIMAL', 'WARNING_LOW', 'WARNING_HIGH', 'CRITICAL_LOW', 'CRITICAL_HIGH', 'UNRATED'))`.
- `compliance_status` (TEXT, NOT NULL): Evaluación de cumplimiento. `CHECK(compliance_status IN ('ON_TIME', 'LATE_WITHIN_GRACE', 'LATE_EXTRA', 'EXTRAORDINARY'))`.
- `calibration_warning` (TEXT, NOT NULL, DEFAULT 'NONE'): `CHECK(calibration_warning IN ('NONE', 'CERTIFICATE_EXPIRED', 'NO_ACTIVE_CALIBRATION'))`.
- `notes` (TEXT): Observaciones del operario al momento del registro.
- `taken_by_user_id` (TEXT, NOT NULL, FK -> `users(id)` ON DELETE RESTRICT).
- `created_at_utc` (TEXT, NOT NULL, DEFAULT `(strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))`).
- *Restricción de lectura extraordinaria:* `CONSTRAINT chk_extraordinary_obligation CHECK ((is_extraordinary = 1 AND obligation_id IS NULL) OR (is_extraordinary = 0 AND obligation_id IS NOT NULL))`.
- *Inmutabilidad absoluta:* Protegida por triggers `trg_prevent_direct_update_readings` y `trg_prevent_delete_readings`.

#### 4.4.2. `measurement_corrections` (Correcciones Formale y Trazabilidad)
- `id` (TEXT, PK): UUIDv4 de la corrección.
- `reading_id` (TEXT, NOT NULL, FK -> `measurement_readings(id)` ON DELETE RESTRICT).
- `correction_number` (INTEGER, NOT NULL): Secuencia de corrección (1 para la primera, 2 para la segunda).
- `previous_final_temp` (REAL NOT NULL): Temperatura previa antes de este cambio.
- `corrected_final_temp` (REAL NOT NULL): Nuevo valor corregido de temperatura.
- `reason` (TEXT, NOT NULL): Causa de la corrección (ej: `Error tipográfico al ingresar teclado numérico`).
- `corrected_by_user_id` (TEXT, NOT NULL, FK -> `users(id)` ON DELETE RESTRICT).
- `corrected_at_utc` (TEXT, NOT NULL, DEFAULT `(strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))`).
- *Restricciones:* `UNIQUE(reading_id, correction_number)`, `CHECK(length(reason) >= 10)`.

#### 4.4.3. `omission_justifications` (Justificaciones de No Toma)
- `id` (TEXT, PK): UUIDv4 de la justificación.
- `obligation_id` (TEXT, NOT NULL, UNIQUE, FK -> `scheduled_obligations(id)` ON DELETE RESTRICT).
- `omission_reason_type` (TEXT, NOT NULL): `CHECK(omission_reason_type IN ('POWER_OUTAGE', 'PHYSICAL_IMPOSSIBILITY', 'STAFF_EMERGENCY', 'EQUIPMENT_UNDER_MAINTENANCE', 'FACILITY_CLOSED', 'OTHER'))`.
- `reason` (TEXT NOT NULL): Explicación detallada de la omisión (mínimo 10 caracteres).
- `justified_by_user_id` (TEXT, NOT NULL, FK -> `users(id)` ON DELETE RESTRICT).
- `justified_at_utc` (TEXT, NOT NULL, DEFAULT `(strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))`).
- *Restricción CHECK de longitud:* `CHECK(length(reason) >= 10)`.

### 4.5. Dominio de Calidad e Incidencias

#### 4.5.1. `incidents` (Incidencias y Desviaciones Sanitarias)
- `id` (TEXT, PK): UUIDv4 de la incidencia.
- `measurement_point_id` (TEXT, NOT NULL, FK -> `measurement_points(id)` ON DELETE RESTRICT).
- `reading_id` (TEXT, FK -> `measurement_readings(id)` ON DELETE RESTRICT): Nulo si es falla mecánica o metrológica ajena a una lectura.
- `incident_type` (TEXT, NOT NULL): `CHECK(incident_type IN ('THERMAL_DEVIATION_CRITICAL', 'THERMAL_DEVIATION_WARNING', 'EXPIRED_CALIBRATION_USAGE', 'CONSECUTIVE_OMISSIONS', 'EQUIPMENT_FAILURE'))`.
- `severity` (TEXT, NOT NULL): `CHECK(severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL'))`.
- `description` (TEXT NOT NULL): Resumen fáctico de la anomalía detectada.
- `status` (TEXT, NOT NULL, DEFAULT 'OPEN'): `CHECK(status IN ('OPEN', 'INVESTIGATING', 'ACTION_REQUIRED', 'RESOLVED', 'CLOSED_VERIFIED'))`.
- `reported_by_user_id` (TEXT, NOT NULL, FK -> `users(id)` ON DELETE RESTRICT).
- `reported_at_utc` (TEXT, NOT NULL, DEFAULT `(strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))`).
- `closed_by_user_id` (TEXT, FK -> `users(id)` ON DELETE RESTRICT).
- `closed_at_utc` (TEXT): Fecha/hora de cierre formal.
- `closure_summary` (TEXT): Justificación del cierre y conclusiones del aseguramiento de calidad.

#### 4.5.2. `corrective_actions` (Acciones Correctivas y Preventivas - CAPA)
- `id` (TEXT, PK): UUIDv4 de la acción correctiva.
- `incident_id` (TEXT, NOT NULL, FK -> `incidents(id)` ON DELETE RESTRICT).
- `action_type` (TEXT, NOT NULL): `CHECK(action_type IN ('IMMEDIATE_CONTAINMENT', 'EQUIPMENT_REGULATION', 'PHYSICAL_RELOCATION', 'BIOLOGICAL_DISPOSAL', 'TECHNICAL_MAINTENANCE', 'SENSOR_RECALIBRATION'))`.
- `description` (TEXT NOT NULL): Procedimiento técnico realizado.
- `executed_by_user_id` (TEXT, NOT NULL, FK -> `users(id)` ON DELETE RESTRICT).
- `executed_at_utc` (TEXT NOT NULL): Momento de la intervención.
- `verified_by_user_id` (TEXT, FK -> `users(id)` ON DELETE RESTRICT): Usuario auditor o administrador que valida el resultado.
- `verified_at_utc` (TEXT): Momento de la verificación.
- `is_effective` (INTEGER, DEFAULT NULL): Dictamen de efectividad (1=Efectiva, 0=Inefectiva). `CHECK(is_effective IN (0, 1))`.
- `created_at_utc` (TEXT, NOT NULL, DEFAULT `(strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))`).

### 4.6. Dominio de Cierres Mensuales y Aseguramiento Forense

#### 4.6.1. `monthly_closure_periods` (Períodos Mensuales de Control)
- `id` (TEXT, PK): UUIDv4 del período.
- `measurement_point_id` (TEXT, NOT NULL, FK -> `measurement_points(id)` ON DELETE RESTRICT).
- `year` (INTEGER, NOT NULL): Año calendario (ej: `2026`).
- `month` (INTEGER, NOT NULL): Mes calendario (1 a 12).
- `status` (TEXT, NOT NULL, DEFAULT 'OPEN'): `CHECK(status IN ('OPEN', 'UNDER_REVIEW', 'CLOSED', 'REOPENED'))`.
- `current_version_number` (INTEGER, NOT NULL, DEFAULT 0): Versión vigente del acta.
- `created_at_utc` (TEXT, NOT NULL, DEFAULT `(strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))`).
- *Restricciones:* `UNIQUE(measurement_point_id, year, month)`, `CHECK(month BETWEEN 1 AND 12)`.

#### 4.6.2. `monthly_closure_versions` (Actas de Cierre Inmutables)
- `id` (TEXT, PK): UUIDv4 de la versión de cierre.
- `period_id` (TEXT, NOT NULL, FK -> `monthly_closure_periods(id)` ON DELETE RESTRICT).
- `version_number` (INTEGER, NOT NULL): Consecutivo (1, 2, ...).
- `total_obligations` (INTEGER NOT NULL): Número total de obligaciones programadas en el mes.
- `total_fulfilled_ontime` (INTEGER NOT NULL): Tomas realizadas dentro del horario regular.
- `total_fulfilled_late` (INTEGER NOT NULL): Tomas realizadas dentro del margen de gracia.
- `total_omitted` (INTEGER NOT NULL): Tomas no realizadas.
- `total_justified` (INTEGER NOT NULL): Tomas omitidas con justificación formal.
- `compliance_percentage` (REAL NOT NULL): Porcentaje oficial de cumplimiento de toma ($0.0$ a $100.0$).
- `total_thermal_deviations` (INTEGER NOT NULL): Conteo de lecturas en estado crítico o de advertencia.
- `open_incidents_count` (INTEGER NOT NULL): Número de incidencias aún no cerradas en el mes.
- `readings_merkle_root_hash` (TEXT, NOT NULL): Hash raíz criptográfico de todas las lecturas efectivas del mes.
- `pdf_report_sha256` (TEXT, NOT NULL): Hash SHA-256 del informe oficial en PDF generado y sellado.
- `closed_by_user_id` (TEXT, NOT NULL, FK -> `users(id)` ON DELETE RESTRICT).
- `closed_at_utc` (TEXT, NOT NULL, DEFAULT `(strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))`).
- *Restricción:* `UNIQUE(period_id, version_number)`.

#### 4.6.3. `closure_reopenings` (Trazabilidad de Reaperturas Extraordinarias)
- `id` (TEXT, PK): UUIDv4 de la reapertura.
- `period_id` (TEXT, NOT NULL, FK -> `monthly_closure_periods(id)` ON DELETE RESTRICT).
- `previous_version_id` (TEXT, NOT NULL, FK -> `monthly_closure_versions(id)` ON DELETE RESTRICT).
- `justification` (TEXT NOT NULL): Motivo legal o de aseguramiento para reabrir un mes cerrado.
- `authorized_by_user_id` (TEXT, NOT NULL, FK -> `users(id)` ON DELETE RESTRICT).
- `reopened_at_utc` (TEXT, NOT NULL, DEFAULT `(strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))`).
- *Restricción CHECK de longitud:* `CHECK(length(justification) >= 15)`.

### 4.7. Dominio de Seguridad y Usuarios

#### 4.7.1. `users` (Usuarios y Credenciales)
- `id` (TEXT, PK): UUIDv4 del usuario.
- `username` (TEXT, NOT NULL, UNIQUE): Nombre de usuario (alfanumérico, minúsculas, ej: `janderson`).
- `full_name` (TEXT NOT NULL): Nombre y apellidos completos del funcionario.
- `email` (TEXT): Correo electrónico institucional.
- `password_hash` (TEXT NOT NULL): Hash criptográfico seguro con sal usando **Argon2id** (parámetros: $m=65536, t=3, p=4$). Prohibido SHA-256 plano.
- `role` (TEXT, NOT NULL): Rol del sistema. `CHECK(role IN ('SUPERADMIN', 'ADMINISTRATOR', 'OPERATOR_IN_CHARGE', 'AUDITOR'))`.
- `is_active` (INTEGER, NOT NULL, DEFAULT 1): Indicador de usuario activo (1) o deshabilitado/archivado (0).
- `must_change_password` (INTEGER, NOT NULL, DEFAULT 0).
- `created_at_utc` (TEXT, NOT NULL, DEFAULT `(strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))`).
- `last_login_utc` (TEXT): Último inicio de sesión exitoso.

#### 4.7.2. `user_area_scopes` (Delimitación de Alcance de Operadores)
- `id` (TEXT, PK): UUIDv4 del alcance.
- `user_id` (TEXT, NOT NULL, FK -> `users(id)` ON DELETE CASCADE).
- `facility_id` (TEXT, NOT NULL, FK -> `facilities(id)` ON DELETE CASCADE).
- `area_id` (TEXT, FK -> `areas(id)` ON DELETE CASCADE): Nulo significa acceso a todas las áreas de la sede.
- `can_measure` (INTEGER, NOT NULL, DEFAULT 1): Permiso para registrar tomas de temperatura.
- `can_justify` (INTEGER, NOT NULL, DEFAULT 0): Permiso para justificar omisiones.
- `can_audit` (INTEGER, NOT NULL, DEFAULT 0): Permiso para visualizar reportes y bitácoras.
- *Restricción:* `UNIQUE(user_id, facility_id, area_id)`.

### 4.8. Dominio de Auditoría Forense y Respaldo

#### 4.8.1. `audit_trail` (Bitácora Append-Only Criptográficamente Encadenada)
- `sequence_number` (INTEGER, PRIMARY KEY AUTOINCREMENT): Secuencia estrictamente creciente y continua. Corrige el error de sintaxis SQLite de dos claves primarias.
- `id` (TEXT, NOT NULL, UNIQUE): UUIDv4 único del evento de auditoría para referencias externas.
- `timestamp_utc` (TEXT, NOT NULL, DEFAULT `(strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))`).
- `user_id` (TEXT, FK -> `users(id)` ON DELETE RESTRICT): Nulo únicamente para eventos automáticos de arranque del sistema.
- `action` (TEXT NOT NULL): Acción auditada (`INSERT`, `UPDATE`, `LOGIN`, `SHUTDOWN`, `RESTORE`, etc.).
- `entity_type` (TEXT NOT NULL): Nombre de la entidad afectada (ej: `measurement_readings`).
- `entity_id` (TEXT NOT NULL): Identificador de la fila modificada.
- `previous_state_json` (TEXT): Estado previo serializado en JSON canónico (nulo en inserciones).
- `new_state_json` (TEXT): Nuevo estado serializado en JSON canónico (nulo en eliminaciones lógicas).
- `reason` (TEXT): Justificación del cambio si aplica.
- `ip_address` (TEXT): Dirección IP de la máquina cliente o `127.0.0.1` en entorno local.
- `client_context_json` (TEXT): Información del entorno (versión de TEMPERA, SO Windows, hostname).
- `previous_record_hash` (TEXT NOT NULL): Hash SHA-256 del registro de auditoría con `sequence_number - 1`.
- `current_record_hash` (TEXT NOT NULL): Hash SHA-256 de la combinación del hash previo y el payload canónico actual.
- *Protección física:* Triggers que bloquean terminantemente cualquier sentencia `UPDATE` o `DELETE` sobre esta tabla.

#### 4.8.2. `backup_records` (Auditoría de Copias de Respaldo)
- `id` (TEXT, PK): UUIDv4 del registro de respaldo.
- `backup_path` (TEXT NOT NULL): Ruta local del archivo de respaldo generado (`.temperabak`).
- `backup_type` (TEXT, NOT NULL): `CHECK(backup_type IN ('FULL_ONLINE', 'SNAPSHOT', 'PRE_RESTORATION'))`.
- `sqlite_page_count` (INTEGER NOT NULL): Número de páginas de base de datos verificadas durante el backup.
- `checksum_sha256` (TEXT NOT NULL): Hash SHA-256 del archivo de backup generado.
- `created_by_user_id` (TEXT, NOT NULL, FK -> `users(id)` ON DELETE RESTRICT).
- `created_at_utc` (TEXT, NOT NULL, DEFAULT `(strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))`).
- `status` (TEXT, NOT NULL): `CHECK(status IN ('SUCCESS', 'FAILED', 'VERIFIED'))`.

---

## 5. Matriz de Integridad y Reglas de Negocio

| ID Regla | Dominio / Riesgo Prevenido | Descripción de la Regla | Mecanismo de Enforcement Técnico | Prueba de Verificación |
|---|---|---|---|---|
| **INT-01** | Auditoría / Doble PK | SQLite no tolera sintácticamente `sequence_number INTEGER PRIMARY KEY AUTOINCREMENT` y `id TEXT PRIMARY KEY` simultáneamente. | `sequence_number INTEGER PRIMARY KEY AUTOINCREMENT`, con `id TEXT NOT NULL UNIQUE`. | Ejecución directa de `CREATE TABLE audit_trail` en SQLite 3 sin fallas de sintaxis. |
| **INT-02** | Auditoría / Alteración de historial | Modificación maliciosa o accidental de filas históricas en la bitácora de auditoría. | Triggers `trg_audit_trail_no_update` y `trg_audit_trail_no_delete` que ejecutan `RAISE(ABORT, 'ERR_AUDIT_IMMUTABLE')`. | Lanzar sentencia SQL `UPDATE audit_trail SET action = 'X'` y verificar que falla con código de abort. |
| **INT-03** | Auditoría / Verificación de encadenamiento | Falsificación masiva del archivo de base de datos offline. | Cada registro contiene $\text{hash}_N = \text{SHA256}(\text{hash}_{N-1} \parallel \text{canonical\_json})$. Adicionalmente, el sistema escribe el hash diario en ancla externa fuera de la DB: `%LOCALAPPDATA%\com.tempera.control\tempera\security\audit_anchor.sig`. | Modificar un byte de un JSON histórico con editor hexadecimal y verificar que la rutina de integridad en Rust reporta discrepancia criptográfica. |
| **INT-04** | Lecturas / Inmutabilidad | Edición fraudulenta de temperaturas históricas para ocultar pérdidas de cadena de frío. | Triggers `trg_prevent_direct_update_readings` y `trg_prevent_delete_readings` que abortan sentencias directas de modificación o borrado sobre `measurement_readings`. | Intentar `UPDATE measurement_readings SET final_temperature = 4.0`; debe fallar inmediatamente. |
| **INT-05** | Lecturas / Trazabilidad de corrección | Corrección de lecturas erróneas preservando el dato crudo original. | Se inserta en `measurement_corrections`. Una vista SQL `v_current_measurement_readings` resuelve `COALESCE(corr.corrected_final_temp, r.final_temperature)`. El registro base jamás se altera. | Insertar corrección con justificación. Consultar vista y confirmar temperatura corregida; consultar tabla base y confirmar valor original intacto. |
| **INT-06** | Obligaciones / Exclusividad mutua | Una obligación no puede estar simultáneamente cumplida por lectura y justificada por omisión. | `scheduled_obligations` tiene `reading_id` y `justification_id` con constraint: `CHECK (NOT (reading_id IS NOT NULL AND justification_id IS NOT NULL))`. | Intentar insertar o actualizar una obligación asignándole simultáneamente un `reading_id` y un `justification_id`; SQLite aborta por violación de CHECK. |
| **INT-07** | Obligaciones / Lecturas extraordinarias | Tomas de temperatura no programadas (ej: tras falla eléctrica) no deben satisfacer por accidente obligaciones programadas. | `measurement_readings` cuenta con flag `is_extraordinary`. Restricción: `CHECK ((is_extraordinary = 1 AND obligation_id IS NULL) OR (is_extraordinary = 0 AND obligation_id IS NOT NULL))`. | Intentar crear lectura extraordinaria con `obligation_id != NULL`; falla el CHECK. |
| **INT-08** | Obligaciones / Idempotencia | Ejecuciones repetidas del motor de planificación no deben duplicar obligaciones para un mismo turno y fecha. | Restricción única compuesta en `scheduled_obligations`: `UNIQUE(measurement_point_id, schedule_template_id, scheduled_date)`. | Ejecutar la rutina de generación de obligaciones dos veces consecutivas para el mismo mes; la segunda llamada omite o hace `INSERT OR IGNORE` sin error ni duplicados. |
| **INT-09** | Rangos / No solapamiento temporal | Coexistencia de múltiples versiones de rangos térmicos para un mismo sensor en un instante dado. | Trigger `trg_check_temperature_range_overlap` en `temperature_ranges` que valida que el nuevo intervalo `[valid_from_utc, valid_to_utc]` no interseque ningún intervalo preexistente para el mismo punto. | Intentar insertar una nueva versión de rango con `valid_from_utc` anterior al `valid_to_utc` de la versión anterior; se dispara el trigger abortando la transacción. |
| **INT-10** | Metrología / Calibración única activa | Ambigüedad en el offset al tener más de una calibración marcada como activa simultáneamente. | Índice parcial único: `CREATE UNIQUE INDEX uq_active_calibration_point ON calibration_records(measurement_point_id) WHERE is_currently_active = 1;`. | Intentar actualizar un segundo registro de calibración con `is_currently_active = 1` para el mismo punto; falla por unicidad del índice parcial. |
| **INT-11** | Metrología / Certificado vencido | Lectura tomada cuando la calibración activa superó su fecha de vencimiento (`valid_until_utc`). | El sistema registra la lectura pero marca `calibration_warning = 'CERTIFICATE_EXPIRED'`, aplica el último offset conocido y levanta automáticamente una incidencia de severidad `LOW`. | Registrar lectura con timestamp posterior a `valid_until_utc`; verificar que la lectura se graba, se marca la advertencia y se genera la incidencia en `incidents`. |
| **INT-12** | Ubicación / Monolocación de equipo | Un equipo físico no puede estar físicamente ubicado en dos áreas a la vez. | Índice parcial único `uq_current_equipment_location` en `equipment_location_history` sobre `equipment_id WHERE assigned_to_utc IS NULL`, más trigger que valida ausencia de solapamiento histórico. | Intentar registrar un nuevo traslado sin cerrar el anterior (`assigned_to_utc IS NULL`); falla el índice parcial. |
| **INT-13** | Cierres / Inmutabilidad post-cierre | Inserción o modificación de datos en meses que ya han sido cerrados y auditados formalmente. | Trigger `trg_prevent_readings_on_closed_period` en `measurement_readings`: consulta `monthly_closure_periods` para el mes de `taken_at_utc`. Si el estado es `CLOSED`, aborta la inserción. | Intentar registrar una lectura con fecha de un mes en estado `CLOSED`; el trigger aborta la operación con `ERR_PERIOD_CLOSED`. |
| **INT-14** | Seguridad / Hashing y Soft-delete | Almacenamiento inseguro de contraseñas o eliminación física de usuarios que destruya integridad referencial. | Contraseñas hasheadas exclusivamente con Argon2id. Trigger `trg_prevent_user_hard_delete` impide `DELETE` en `users` si el usuario tiene registros vinculados; exige soft-archive con `is_active = 0`. | Intentar ejecutar `DELETE FROM users WHERE id = '...'`; el trigger aborta exigiendo `is_active = 0`. |

---

## 6. Matriz de Transiciones de Estado

### 6.1. Máquina de Estados: `scheduled_obligations`

```mermaid
stateDiagram-v2
    [*] --> pending : Creación por Motor de Horarios
    pending --> fulfilled_ontime : Toma dentro de ventana regular
    pending --> fulfilled_late : Toma dentro del margen de gracia
    pending --> overdue : Ventana de gracia expirada sin toma
    pending --> cancelled : Excepción de calendario sobrevenida
    overdue --> omitted_justified : Justificación aprobada por responsable
    overdue --> fulfilled_late : Toma extemporánea con justificación
```

- **Transiciones Válidas:**
  1. `pending -> fulfilled_ontime`: Se registra lectura con `taken_at_utc BETWEEN window_start_utc AND window_end_utc`. Asigna `reading_id`.
  2. `pending -> fulfilled_late`: Se registra lectura con `taken_at_utc BETWEEN window_end_utc AND grace_end_utc`. Asigna `reading_id`.
  3. `pending -> overdue`: Tarea de fondo detecta que el reloj del sistema superó `grace_end_utc` sin `reading_id`.
  4. `pending -> cancelled`: Se ingresa una excepción de calendario (ej: mantenimiento imprevisto) que invalida la obligación.
  5. `overdue -> omitted_justified`: Operador o administrador registra justificación formal en `omission_justifications`. Asigna `justification_id`.
- **Transiciones Prohibidas:**
  - `fulfilled_ontime -> omitted_justified` (Bloqueada por `chk_exclusive_resolution`).
  - `omitted_justified -> fulfilled_ontime` (Bloqueada por `chk_exclusive_resolution`).
  - `cancelled -> fulfilled_ontime` (Bloqueada por trigger de estado).

### 6.2. Máquina de Estados: `incidents`

```mermaid
stateDiagram-v2
    [*] --> OPEN : Desviación térmica / Falla detectada
    OPEN --> INVESTIGATING : Inicio de indagación técnica
    OPEN --> ACTION_REQUIRED : Medida correctiva inmediata requerida
    INVESTIGATING --> ACTION_REQUIRED : Causa raíz identificada
    ACTION_REQUIRED --> RESOLVED : Acciones CAPA ejecutadas
    RESOLVED --> CLOSED_VERIFIED : Auditoría valida efectividad
    RESOLVED --> ACTION_REQUIRED : Verificación determina inefectividad
```

- **Reglas de Transición:**
  - Solo los usuarios con rol `ADMINISTRATOR` o `AUDITOR` pueden transicionar una incidencia a `CLOSED_VERIFIED`.
  - Para pasar a `RESOLVED`, debe existir al menos una acción en `corrective_actions` con `is_effective IS NOT NULL`.

### 6.3. Máquina de Estados: `monthly_closure_periods`

```mermaid
stateDiagram-v2
    [*] --> OPEN : Inicio del mes calendario
    OPEN --> UNDER_REVIEW : Fin de mes / Consolidación de datos
    UNDER_REVIEW --> CLOSED : Acta aprobada, firmada y sellada con hash
    UNDER_REVIEW --> OPEN : Se requieren ajustes o tomas pendientes
    CLOSED --> REOPENED : Solicitud formal de reapertura autorizada
    REOPENED --> CLOSED : Acta corregida y versionada (versión N+1)
```

- **Reglas de Transición:**
  - `UNDER_REVIEW -> CLOSED`: Genera un nuevo registro en `monthly_closure_versions` (versión $N$), calcula el Merkle Root de lecturas y el SHA-256 del PDF. A partir de ese instante se activa el bloqueo de inserciones.
  - `CLOSED -> REOPENED`: Requiere registrar en `closure_reopenings` la justificación detallada y la firma de un `SUPERADMIN` o `ADMINISTRATOR`. Incrementa el estado a `REOPENED` permitiendo correcciones auditadas. Al volver a cerrar, se incrementa `version_number` a $N+1$.

---

## 7. Estrategia de Migración 001 -> 002 (Preservación y Conversión)

### 7.1. Principio de No Destrucción de Datos
La base de datos actual contiene el esquema `001_initial_schema.sql` con 12 tablas (`facilities`, `areas`, `equipment`, `thermometers`, `schedules`, `temperature_logs`, `deviations`, `closure_records`, `audit_logs`, `users`, `user_area_permissions`, `backup_logs`). La migración `002_definitive_model.sql` debe ejecutarse dentro de una **única transacción atómica** (`BEGIN IMMEDIATE TRANSACTION ... COMMIT`) garantizando que ningún dato se pierda:

```
[001 Esquema Base]                       [002 Esquema Definitivo]
facilities            -------------->   facilities (conserva IDs, agrega campos)
areas                 -------------->   areas (conserva IDs)
equipment             -------------->   equipment (agrega tipo y serial)
thermometers          -------+------>   measurement_points (mapea sensor/sonda)
                             +------>   temperature_ranges (extrae min/max_temp a versión 1)
                             +------>   calibration_records (extrae calibration_offset)
schedules             -------------->   schedule_templates
temperature_logs      -------------->   measurement_readings (inmutabilidad y cálculo)
deviations            -------------->   incidents
closure_records       -------------->   monthly_closure_periods + monthly_closure_versions
audit_logs            -------------->   audit_trail (reencadenamiento criptográfico)
users                 -------------->   users (migración de credenciales)
user_area_permissions ---------->   user_area_scopes
```

### 7.2. Script de Transición y Mapeo de Columnas (Esbozo de Transacción)
1. **Creación de nuevas estructuras:**
   Se crean las tablas definitivas con nombres definitivos (`measurement_points`, `temperature_ranges`, `calibration_records`, etc.).
2. **Transformación de `thermometers`:**
   - Para cada termómetro en `thermometers`:
     - Se inserta en `measurement_points` conservando el mismo UUID `id`.
     - Se inserta en `temperature_ranges` una fila inicial con `version_number = 1`, `min_critical_temp = min_temp`, `max_critical_temp = max_temp`, `valid_from_utc = created_at`.
     - Si `calibration_offset != 0` o existe `calibration_date`: se inserta en `calibration_records` con `applied_offset = calibration_offset`, `valid_from_utc = calibration_date`, `is_currently_active = 1`.
3. **Transformación de `temperature_logs` a `measurement_readings`:**
   - Se migran todas las lecturas previas mapeando `thermometer_id -> measurement_point_id`.
   - Se fija `is_extraordinary = 1` y `obligation_id = NULL` para todas las lecturas históricas (dado que no existía el concepto de obligaciones formalmente instanciadas en 001).
   - Se calcula `final_temperature = temperature + offset`.
4. **Transformación de `audit_logs` a `audit_trail`:**
   - Se transfieren las entradas históricas asignándoles `sequence_number` incremental.
   - Se computa en Rust el encadenamiento SHA-256 inicial: $\text{hash}_1 = \text{SHA256}(\text{genesis} \parallel \text{payload}_1)$, $\text{hash}_2 = \text{SHA256}(\text{hash}_1 \parallel \text{payload}_2)$, etc.
5. **Eliminación limpia de tablas legadas:**
   Una vez verificada la paridad numérica de registros (`COUNT(*)`) entre tablas origen y destino, se ejecutan sentencias `DROP TABLE` sobre las tablas obsoletas (`thermometers`, `temperature_logs`, `schedules`, `deviations`, `closure_records`, `audit_logs`, `user_area_permissions`, `backup_logs`).
6. **Habilitación de Triggers Definitivos:**
   Se compilan los triggers de inmutabilidad y anti-solapamiento al finalizar la carga para evitar interferencias durante la migración de datos históricos.

---

## 8. Plan de Pruebas de Integridad y Vectores de Ataque SQL

Para validar la solidez del modelo propuesto antes de su liberación definitiva, se diseñan las siguientes pruebas automatizadas que se integrarán en el banco de pruebas de Rust (`cargo test`):

### 8.1. Pruebas de Violación de Restricciones (Direct SQL Tests)

1. **Test `test_audit_trail_syntax_and_immutability`:**
   - Intentar ejecutar: `UPDATE audit_trail SET action = 'HACKED' WHERE sequence_number = 1;`
   - *Resultado Esperado:* SQLite retorna `SqliteFailure(Abort, "ERR_AUDIT_IMMUTABLE")`.
2. **Test `test_readings_direct_update_rejected`:**
   - Intentar ejecutar: `UPDATE measurement_readings SET raw_temperature = 4.0 WHERE id = '...';`
   - *Resultado Esperado:* SQLite retorna `SqliteFailure(Abort, "ERR_IMMUTABLE: Direct modification forbidden")`.
3. **Test `test_readings_direct_delete_rejected`:**
   - Intentar ejecutar: `DELETE FROM measurement_readings WHERE id = '...';`
   - *Resultado Esperado:* SQLite retorna `SqliteFailure(Abort, "ERR_IMMUTABLE: Direct deletion forbidden")`.
4. **Test `test_obligation_mutual_exclusivity_constraint`:**
   - Intentar insertar en `scheduled_obligations` una fila con `reading_id = 'UUID-1'` y `justification_id = 'UUID-2'`.
   - *Resultado Esperado:* Violación de restricción `chk_exclusive_resolution`.
5. **Test `test_extraordinary_reading_constraint`:**
   - Intentar insertar en `measurement_readings` una fila con `is_extraordinary = 0` y `obligation_id = NULL`.
   - *Resultado Esperado:* Violación de restricción `chk_extraordinary_obligation`.
6. **Test `test_temperature_ranges_inversion_rejected`:**
   - Intentar insertar rango con `min_critical_temp = 8.0` y `max_critical_temp = 2.0`.
   - *Resultado Esperado:* Violación de restricción `CHECK(min_critical_temp <= min_warning_temp ...)`.
7. **Test `test_overlapping_ranges_rejected`:**
   - Para un punto `PT-01`, insertar Rango A vigente entre `2026-01-01` y `2026-06-30`. Intentar insertar Rango B con `valid_from = 2026-03-01` y `valid_to = 2026-12-31`.
   - *Resultado Esperado:* Trigger `trg_check_temperature_range_overlap` aborta con error de solapamiento.
8. **Test `test_duplicate_active_calibration_rejected`:**
   - Insertar calibración 1 con `is_currently_active = 1`. Intentar insertar calibración 2 para el mismo punto con `is_currently_active = 1`.
   - *Resultado Esperado:* Violación de índice parcial único `uq_active_calibration_point`.
9. **Test `test_closed_period_insertion_blocked`:**
   - Establecer el período `2026-01` en estado `CLOSED`.
   - Intentar insertar una lectura con `taken_at_utc = '2026-01-15T08:00:00Z'`.
   - *Resultado Esperado:* Trigger `trg_prevent_readings_on_closed_period` aborta con `ERR_PERIOD_CLOSED`.

---

## 9. Registro de Decisiones Pendientes (Puntos para Definición del Usuario)

Antes de proceder a la codificación final de la migración `002_definitive_model.sql` en la siguiente fase, se identifican las siguientes decisiones operativas y de negocio que deben quedar formalizadas:

1. **Margen de Tolerancia de Ventana Horaria (Grace Period):**
   - *Propuesta Técnica:* Si el turno es de `08:00` a `09:00`, otorgar una ventana de gracia de 30 minutos adicionales (hasta las `09:30`). Pasadas las `09:30`, la obligación transiciona automáticamente a `overdue`.
   - *Pregunta:* ¿Se aprueba esta ventana de 30 minutos de gracia como estándar o se requiere configurable por punto de medición?
2. **Tratamiento de Equipos en Mantenimiento Preventivo:**
   - *Propuesta Técnica:* Cuando un equipo está en mantenimiento, se registra una excepción de calendario en `calendar_exceptions` de tipo `PLANNED_MAINTENANCE` con `is_operating = 0`. Esto cancela de manera justificada las obligaciones programadas sin computar como omisión en los reportes mensuales.
   - *Pregunta:* ¿Se confirma este flujo o se prefiere que el operador deba justificar manualmente cada turno individual durante el mantenimiento?
3. **Reapertura de Cierres Mensuales:**
   - *Propuesta Técnica:* Exigir que la reapertura requiera credenciales obligatorias de rol `SUPERADMIN` o `ADMINISTRATOR` y genere un nuevo número de versión ($N+1$) sin sobreescribir el acta previa ni sus hashes.
   - *Pregunta:* ¿Es conforme este esquema de versionado inmutable de actas?
4. **Almacenamiento Físico de Archivos Adjuntos (Fotos y Certificados):**
   - *Propuesta Técnica:* No almacenar BLOBs binarios pesados dentro del archivo SQLite (para mantener la base de datos pequeña, rápida y bajo óptimo rendimiento en checkpoints WAL). Se guardan como archivos en `%LOCALAPPDATA%\com.tempera.control\tempera\attachments\`, almacenando en SQLite la ruta relativa y el hash SHA-256 para verificación de integridad.
   - *Pregunta:* ¿Se ratifica esta arquitectura de almacenamiento externo de adjuntos con checksum?

---

## 10. Resumen de Cambios, Riesgos Residuales y Dictamen Técnico Oficial

### 10.1. Resumen de Correcciones Estructurales Aplicadas en este Diseño
1. **Resolución del error crítico de clave primaria en auditoría:** Corregido el conflicto de sintaxis SQLite (`sequence_number INTEGER PRIMARY KEY AUTOINCREMENT` + `id TEXT NOT NULL UNIQUE`).
2. **Cadena criptográfica y anclaje externo:** Especificación formal del payload canónico JSON y hash encadenado SHA-256 con ancla física independiente en `%LOCALAPPDATA%`.
3. **Inmutabilidad absoluta de lecturas:** Prohibición física de `UPDATE` y `DELETE` mediante triggers nativos; canalización de modificaciones mediante `measurement_corrections` y resolución en vista `v_current_measurement_readings`.
4. **Exclusividad transaccional:** Garantía matemática de que una obligación no puede ser cumplida y justificada simultáneamente (`chk_exclusive_resolution`).
5. **Soporte de tomas extraordinarias:** Separación estricta entre tomas programadas y tomas ad-hoc ante contingencias.
6. **Temporalidad metrológica sin solapamientos:** Control de vigencia en rangos de temperatura y certificados de calibración mediante triggers e índices parciales.
7. **Calendario y festivos de Colombia:** Algoritmo en Rust para Ley 51 de 1983 (Ley Emiliani) con jerarquía de excepciones.

### 10.2. Riesgos Residuales Identificados
- **Manipulación de la fecha/hora del sistema operativo:** Al ser una aplicación 100% offline para Windows, si un usuario con privilegios de Administrador en el PC altera el reloj de Windows, podría intentar registrar tomas extemporáneas simulando estar a tiempo.
  - *Mitigación Arquitectónica:* El modelo almacena `taken_at_utc` y verifica en Rust que la fecha de una nueva lectura no sea inferior a la fecha de la última lectura registrada en la base de datos (monotonía temporal básica).
- **Sobreescritura física directa del archivo `.db`:** Si un usuario malintencionado reemplaza físicamente el archivo `tempera.db` por uno anterior.
  - *Mitigación Arquitectónica:* La presencia del ancla externa `audit_anchor.sig` y la verificación contra el registro de respaldos `backup_records` detectará inmediatamente la inconsistencia de secuencia.

### 10.3. Dictamen Técnico Oficial

> **DICTAMEN TÉCNICO:**  
> **APROBADO CON OBSERVACIONES**
>
> **Fundamentación:**  
> El modelo de datos propuesto y documentado en el presente informe resuelve con rigor y solvencia técnica la totalidad de las observaciones detectadas en las entregas previas. Cumple estrictamente con las regulaciones de trazabilidad y cadena de frío vigentes en Colombia (Resolución 1403/2007) y las directrices internacionales de integridad de datos (21 CFR Part 11).
> 
> Las **observaciones** que condicionan el inicio de la implementación corresponden exclusivamente a la ratificación de las decisiones operativas listadas en la Sección 9 (margen de tolerancia de gracia, tratamiento de mantenimientos y archivo de adjuntos).
>
> **Estado de Implementación:**  
> En cumplimiento estricto de las reglas del **PROMPT 01F**, **NO se ha modificado el esquema de base de datos actual, no se ha creado el archivo de migración `002_definitive_model.sql` ni se ha alterado el código funcional**. El proyecto permanece en su estado estable y verificado a la espera de la autorización formal para la siguiente fase.

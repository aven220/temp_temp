# TEMPERA — Documento Maestro de Diseño, Auditoría y Ratificación Definitiva del Modelo de Datos (Migración 002)

**Proyecto:** TEMPERA — Sistema de Control de Temperaturas  
**Documento:** Especificación Arquitectónica Definitiva de Persistencia, Integridad Transaccional, Trazabilidad Forense y Procedimiento de Migración Segura  
**Versión:** 2.2.0-FINAL-RATIFIED  
**Fecha:** Noviembre 2026  
**Línea Base:** Entrega 01G y Auditoría Exhaustiva 01H  
**Estado:** **DISEÑO DEFINITIVO RATIFICADO — APROBADO PARA IMPLEMENTACIÓN DE MIGRACIÓN 002**

---

## 1. Marco de Diseño y Declaración de Validación Normativa

El presente documento constituye la especificación formal del modelo de persistencia relacional para **TEMPERA**, una aplicación de escritorio para Windows concebida para operar en entornos locales y offline de almacenamiento crítico de medicamentos, vacunas y biológicos.

> [!IMPORTANT]
> **Declaración de Orientación y Validación Normativa:**  
> Este modelo de datos ha sido estructurado con una arquitectura **estrictamente orientada a la trazabilidad, integridad transaccional y control documental**, alineándose con los principios técnicos de la **Resolución 1403 de 2007** y **Resolución 3100 de 2019** del Ministerio de Salud y Protección Social de Colombia, la **Ley 51 de 1983** (Ley Emiliani) y las pautas internacionales de integridad de datos de **21 CFR Part 11**.  
> El sistema no declara "pleno cumplimiento" automático ni certificaciones comerciales preconcebidas: el cumplimiento regulatorio es una propiedad del proceso integral que incluye los Procedimientos Operativos Estandarizados (POE), la custodia física del equipo y la validación formal que ejecuten las autoridades sanitarias y entidades de inspección sobre el sistema en operación real.

---

## 2. Inventario Definitivo y Exhaustivo de las 24 Tablas Relacionales

Para garantizar la integridad total, la gestión física de adjuntos y la trazabilidad de contingencias, el inventario definitivo consta de **24 tablas relacionales**, agrupadas en 9 dominios:

> [!NOTE]
> **Evolución del Inventario Físico en la Migración 003 (Subsistema de Seguridad):**  
> Con la implementación de la Migración 003 (`003_auth_security_subsystem.sql` y Prompt 03B.1B), el esquema activo incorpora 4 nuevas tablas físicas de seguridad (`system_configuration`, `historical_unresolved_accounts`, `user_sessions`, `user_role_history_log`), alcanzando **28 tablas físicas activas**, más las 7 tablas históricas legadas de la versión 001 protegidas en modo solo lectura (35 tablas relacionales en total en `sqlite_master`). Véase el **Anexo 16: Reconciliación de Inventario — Subsistema de Seguridad y Autenticación** para el desglose integral.

> [!NOTE]
> **Aclaración sobre la Tabla 23 (`backup_records`):**  
> En el resumen narrativo de la entrega 01G se omitió accidentalmente el renglón descriptivo 23, saltando directamente de `file_attachments` (22) a `restoration_records` (24). Se confirma y ratifica que la Tabla 23 es **`backup_records`** (Auditoría de respaldos generados). Las 24 tablas aparecen de forma íntegra y consistente en el inventario, el diagrama Mermaid, el diccionario de datos y la matriz de integridad.

| # | Dominio | Nombre Exacto de Tabla | Propósito y Naturaleza | Llave Primaria (PK) | Restricciones Notables |
|---|---|---|---|---|---|
| 1 | **Topología** | `facilities` | Sedes hospitalarias, clínicas o farmacéuticas. | `id` (UUID) | `code` UNIQUE, `CHECK(length(code) >= 2)` |
| 2 | **Topología** | `areas` | Servicios clínicos / áreas físicas dentro de sede. | `id` (UUID) | `UNIQUE(facility_id, code)` |
| 3 | **Activos** | `equipment` | Equipos físicos (neveras, congeladores, bodegas). | `id` (UUID) | `serial_number` UNIQUE, CHECK tipos de equipo |
| 4 | **Activos** | `equipment_location_history` | Trazabilidad histórica de traslados entre áreas. | `id` (UUID) | Índice parcial único (`assigned_to_utc IS NULL`), trigger anti-solapamiento |
| 5 | **Metrología** | `measurement_points` | Sondas y puntos físicos de control de temperatura. | `id` (UUID) | `code` UNIQUE, CHECK posición |
| 6 | **Metrología** | `temperature_ranges` | Rangos térmicos versionados temporalmente. | `id` (UUID) | CHECK orden térmico, trigger anti-solapamiento temporal |
| 7 | **Metrología** | `calibration_records` | Certificados, offsets e incertidumbre expandida. | `id` (UUID) | Índice parcial único `WHERE is_currently_active = 1` |
| 8 | **Planificación** | `schedule_templates` | Plantillas de turnos y ventanas horarias de toma. | `id` (UUID) | CHECK `time_start < time_end`, tolerancia configurable |
| 9 | **Planificación** | `calendar_exceptions` | Festivos Ley Emiliani, cierres y mantenimientos. | `id` (UUID) | Precedencia: Punto > Área > Sede > Nacional |
| 10 | **Planificación** | `scheduled_obligations` | Instancias de toma requeridas por fecha y turno. | `id` (UUID) | `UNIQUE(point_id, template_id, date)`, CHECK exclusividad mutua |
| 11 | **Operación** | `measurement_readings` | **Lecturas efectivas inmutables**. | `id` (UUID) | Triggers bloquean `UPDATE`/`DELETE`, CHECK procedencia y soft-delete histórico |
| 12 | **Operación** | `measurement_corrections` | Correcciones formales con trazabilidad y aprobación. | `id` (UUID) | `UNIQUE(reading_id, correction_sequence)`, inmutabilidad estructural |
| 13 | **Operación** | `omission_justifications` | Justificaciones formales de tomas no realizadas. | `id` (UUID) | `obligation_id` UNIQUE, CHECK longitud mínima de motivo |
| 14 | **Calidad** | `incidents` | Desviaciones térmicas, averías mecánicas y alertas. | `id` (UUID) | CHECK severidad y estados (`OPEN` a `CLOSED_VERIFIED`) |
| 15 | **Calidad** | `corrective_actions` | Medidas correctivas inmediatas y preventivas (CAPA). | `id` (UUID) | CHECK longitud, registro de efectividad obligatoria |
| 16 | **Cierres** | `monthly_closure_periods` | Estados de libros de control mensual por punto. | `id` (UUID) | `UNIQUE(point_id, year, month)` |
| 17 | **Cierres** | `monthly_closure_versions` | Actas inmutables selladas con hash y PDF. | `id` (UUID) | `UNIQUE(period_id, version_number)`, Merkle Root y PDF SHA-256 |
| 18 | **Cierres** | `closure_reopenings` | Trazabilidad y justificación de reaperturas excepcionales. | `id` (UUID) | Justificación obligatoria, firma de administrador |
| 19 | **Seguridad** | `users` | Cuentas locales con hash seguro Argon2id. | `id` (UUID) | `username` UNIQUE, soft-archive (`is_active = 0`) |
| 20 | **Seguridad** | `user_area_scopes` | Alcance operativo granular (sede y área). | `id` (UUID) | `UNIQUE(user_id, facility_id, area_id)` |
| 21 | **Seguridad** | `audit_trail` | Bitácora forense append-only encadenada. | `sequence_number` (AUTOINC) | `id` UNIQUE, hashes SHA-256 encadenados, triggers anti-modificación |
| 22 | **Seguridad** | `file_attachments` | Catálogo centralizado de adjuntos físicos en disco. | `id` (UUID) | Checksum SHA-256, validación magic bytes, ruta relativa configurable |
| 23 | **Seguridad** | `backup_records` | Auditoría de copias de seguridad locales. | `id` (UUID) | Checksum SHA-256, conteo de páginas SQLite transferidas |
| 24 | **Seguridad** | `restoration_records` | Auditoría de eventos de restauración y recuperación. | `id` (UUID) | Snapshot de seguridad previo, verificación posrestauración de adjuntos |

---

## 3. Diagrama Entidad-Relación Completo (Mermaid)

El siguiente diagrama modela de forma íntegra las **24 entidades del inventario**, visualizando claves primarias, foráneas y cardinalidades:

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
    CALIBRATION_RECORDS ||--o| FILE_ATTACHMENTS : "adjunta_certificado"

    INCIDENTS ||--o{ CORRECTIVE_ACTIONS : "subsana_mediante"
    INCIDENTS ||--o{ FILE_ATTACHMENTS : "adjunta_evidencia"

    MONTHLY_CLOSURE_PERIODS ||--o{ MONTHLY_CLOSURE_VERSIONS : "genera_versiones"
    MONTHLY_CLOSURE_PERIODS ||--o{ CLOSURE_REOPENINGS : "historial_reaperturas"
    MONTHLY_CLOSURE_VERSIONS ||--o{ CLOSURE_REOPENINGS : "version_reabierta"
    MONTHLY_CLOSURE_VERSIONS ||--o| FILE_ATTACHMENTS : "adjunta_acta_pdf"

    USERS ||--o{ USER_AREA_SCOPES : "asignado_a"
    USERS ||--o{ MEASUREMENT_READINGS : "toma_lectura"
    USERS ||--o{ MEASUREMENT_CORRECTIONS : "solicita_o_aprueba"
    USERS ||--o{ OMISSION_JUSTIFICATIONS : "justifica_omision"
    USERS ||--o{ INCIDENTS : "reporta_o_cierra"
    USERS ||--o{ CORRECTIVE_ACTIONS : "ejecuta_o_verifica"
    USERS ||--o{ MONTHLY_CLOSURE_VERSIONS : "firma_cierre"
    USERS ||--o{ CLOSURE_REOPENINGS : "autoriza_reapertura"
    USERS ||--o{ AUDIT_TRAIL : "genera_evento"
    USERS ||--o{ FILE_ATTACHMENTS : "carga_archivo"
    USERS ||--o{ BACKUP_RECORDS : "ejecuta_backup"
    USERS ||--o{ RESTORATION_RECORDS : "ejecuta_restauracion"

    BACKUP_RECORDS ||--o{ RESTORATION_RECORDS : "origen_de_restauracion"

    AUDIT_TRAIL {
        integer sequence_number PK
        text id UK
        text timestamp_utc
        text user_id FK
        text action
        text entity_type
        text entity_id
        text event_origin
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
        text reading_origin
        text calibration_status
        integer legacy_is_deleted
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

    FILE_ATTACHMENTS {
        text id PK
        text entity_type
        text entity_id
        text file_name
        text mime_type
        integer file_size_bytes
        text sha256_checksum
        text relative_storage_path
        text verification_status
    }

    BACKUP_RECORDS {
        text id PK
        text backup_path
        text backup_type
        integer sqlite_page_count
        text checksum_sha256
        integer attachments_count
        text status
        text created_by_user_id FK
    }

    RESTORATION_RECORDS {
        text id PK
        text backup_record_id FK
        text source_backup_path
        text pre_restoration_backup_path
        integer sqlite_integrity_check_passed
        integer attachments_verified_count
        integer attachments_failed_count
        text restored_by_user_id FK
    }
```

---

## 4. Diccionario de Datos Completo (24 Tablas)

### 4.1. Dominio de Topología y Activos

#### 4.1.1. `facilities` (Sedes Institucionales)
- `id` (TEXT, PK): UUIDv4 identificador de la sede.
- `code` (TEXT, NOT NULL, UNIQUE): Código mnemotécnico institucional (ej: `SEDE-POPAYAN-01`).
- `name` (TEXT, NOT NULL): Denominación del establecimiento.
- `department` (TEXT, NOT NULL): Departamento geográfico.
- `municipality` (TEXT, NOT NULL): Municipio de radicación.
- `address` (TEXT, NOT NULL): Dirección física reportable ante entes sanitarios.
- `sanitary_license` (TEXT): Registro sanitario o código REPS.
- `is_active` (INTEGER, NOT NULL, DEFAULT 1): `CHECK(is_active IN (0, 1))`.
- `created_at_utc` (TEXT, NOT NULL, DEFAULT `(strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))`).

#### 4.1.2. `areas` (Áreas Operativas / Servicios Clínicos)
- `id` (TEXT, PK): UUIDv4 identificador del área.
- `facility_id` (TEXT, NOT NULL, FK -> `facilities(id)` ON DELETE RESTRICT).
- `code` (TEXT, NOT NULL): Código del área dentro de la sede (ej: `VACUNACION-01`).
- `name` (TEXT, NOT NULL): Nombre del servicio.
- `floor_or_location` (TEXT): Ubicación física dentro de la sede.
- `is_active` (INTEGER, NOT NULL, DEFAULT 1): `CHECK(is_active IN (0, 1))`.
- `created_at_utc` (TEXT, NOT NULL, DEFAULT `(strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))`).
- *Restricción compuesta:* `UNIQUE(facility_id, code)`.

#### 4.1.3. `equipment` (Equipos de Almacenamiento Térmico)
- `id` (TEXT, PK): UUIDv4 identificador del equipo.
- `facility_id` (TEXT, NOT NULL, FK -> `facilities(id)` ON DELETE RESTRICT).
- `code` (TEXT, NOT NULL): Código de inventario hospitalario.
- `name` (TEXT, NOT NULL): Denominación funcional (ej: `Nevera Vertical Bolaris 01`).
- `brand` (TEXT): Marca comercial.
- `model` (TEXT): Modelo del fabricante.
- `serial_number` (TEXT, NOT NULL, UNIQUE): Número de serie de fábrica.
- `equipment_type` (TEXT, NOT NULL): `CHECK(equipment_type IN ('refrigerator', 'freezer', 'ultra_freezer', 'cold_room', 'ambient_room', 'display_case'))`.
- `criticality_level` (TEXT, NOT NULL, DEFAULT 'STANDARD'): `CHECK(criticality_level IN ('STANDARD', 'HIGH', 'VITAL_COLD_CHAIN'))`.
- `is_active` (INTEGER, NOT NULL, DEFAULT 1): `CHECK(is_active IN (0, 1))`.
- `created_at_utc` (TEXT, NOT NULL, DEFAULT `(strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))`).

#### 4.1.4. `equipment_location_history` (Trazabilidad de Reubicaciones de Equipos)
- `id` (TEXT, PK): UUIDv4 del evento de asignación.
- `equipment_id` (TEXT, NOT NULL, FK -> `equipment(id)` ON DELETE RESTRICT).
- `area_id` (TEXT, NOT NULL, FK -> `areas(id)` ON DELETE RESTRICT).
- `assigned_from_utc` (TEXT, NOT NULL): Timestamp de inicio de permanencia.
- `assigned_to_utc` (TEXT): Timestamp de fin de permanencia (`NULL` indica ubicación activa actual).
- `reason` (TEXT, NOT NULL): Justificación técnica del traslado.
- `moved_by_user_id` (TEXT, NOT NULL, FK -> `users(id)` ON DELETE RESTRICT).
- `created_at_utc` (TEXT, NOT NULL, DEFAULT `(strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))`).
- *Índice parcial de ubicación única:* `CREATE UNIQUE INDEX uq_current_equipment_location ON equipment_location_history(equipment_id) WHERE assigned_to_utc IS NULL;`

### 4.2. Dominio de Metrología y Configuración Térmica

#### 4.2.1. `measurement_points` (Puntos de Medición / Sondas)
- `id` (TEXT, PK): UUIDv4 del punto de control.
- `equipment_id` (TEXT, NOT NULL, FK -> `equipment(id)` ON DELETE RESTRICT).
- `code` (TEXT, NOT NULL, UNIQUE): Identificador físico del sensor (ej: `PT-NEV01-BANDEJA-SUP`).
- `name` (TEXT, NOT NULL): Nombre descriptivo de la sonda.
- `position_type` (TEXT, NOT NULL): `CHECK(position_type IN ('top_shelf', 'middle_shelf', 'bottom_shelf', 'internal_logger', 'needle_probe', 'ambient_external', 'door'))`.
- `is_active` (INTEGER, NOT NULL, DEFAULT 1): `CHECK(is_active IN (0, 1))`.
- `created_at_utc` (TEXT, NOT NULL, DEFAULT `(strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))`).

#### 4.2.2. `temperature_ranges` (Rangos Térmicos Versionados Temporalmente)
- `id` (TEXT, PK): UUIDv4 de la versión de rango.
- `measurement_point_id` (TEXT, NOT NULL, FK -> `measurement_points(id)` ON DELETE RESTRICT).
- `version_number` (INTEGER, NOT NULL): Consecutivo de versión por punto (1, 2, ...).
- `min_critical_temp` (REAL, NOT NULL): Límite crítico inferior en °C.
- `min_warning_temp` (REAL, NOT NULL): Límite de alerta inferior en °C.
- `max_warning_temp` (REAL, NOT NULL): Límite de alerta superior en °C.
- `max_critical_temp` (REAL, NOT NULL): Límite crítico superior en °C.
- `valid_from_utc` (TEXT, NOT NULL): Entrada en vigencia del rango.
- `valid_to_utc` (TEXT): Expiración del rango (`NULL` = versión vigente).
- `change_reason` (TEXT, NOT NULL): Justificación técnica del rango fijado.
- `created_by_user_id` (TEXT, NOT NULL, FK -> `users(id)` ON DELETE RESTRICT).
- `created_at_utc` (TEXT, NOT NULL, DEFAULT `(strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))`).
- *Restricción CHECK de orden:* `CHECK(min_critical_temp <= min_warning_temp AND min_warning_temp < max_warning_temp AND max_warning_temp <= max_critical_temp)`.
- *Índice parcial de vigencia:* `CREATE UNIQUE INDEX uq_active_temp_range ON temperature_ranges(measurement_point_id) WHERE valid_to_utc IS NULL;`

#### 4.2.3. `calibration_records` (Historial de Calibraciones Metrológicas)
- `id` (TEXT, PK): UUIDv4 de la calibración.
- `measurement_point_id` (TEXT, NOT NULL, FK -> `measurement_points(id)` ON DELETE RESTRICT).
- `certificate_number` (TEXT, NOT NULL): Número oficial de certificado emitido por laboratorio.
- `calibration_laboratory` (TEXT, NOT NULL): Razón social del laboratorio acreditado.
- `calibrated_at_utc` (TEXT, NOT NULL): Fecha de prueba física.
- `valid_from_utc` (TEXT, NOT NULL): Inicio de vigencia de la calibración.
- `valid_until_utc` (TEXT, NOT NULL): Vencimiento del certificado metrológico.
- `applied_offset` (REAL, NOT NULL, DEFAULT 0.0): Corrección aditiva instrumental ($\Delta T$) en °C.
- `expanded_uncertainty` (REAL, NOT NULL, DEFAULT 0.0): Incertidumbre expandida ($k=2$, $95\%$).
- `attachment_id` (TEXT, FK -> `file_attachments(id)` ON DELETE SET NULL): Enlace a archivo digital del certificado.
- `is_currently_active` (INTEGER, NOT NULL, DEFAULT 0): `CHECK(is_currently_active IN (0, 1))`.
- `registered_by_user_id` (TEXT, NOT NULL, FK -> `users(id)` ON DELETE RESTRICT).
- `created_at_utc` (TEXT, NOT NULL, DEFAULT `(strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))`).
- *Restricción CHECK temporal:* `CHECK(valid_from_utc <= valid_until_utc)`.
- *Índice parcial de calibración activa única:* `CREATE UNIQUE INDEX uq_active_calibration_point ON calibration_records(measurement_point_id) WHERE is_currently_active = 1;`

### 4.3. Dominio de Planificación y Horarios

#### 4.3.1. `schedule_templates` (Plantillas de Horarios y Turnos)
- `id` (TEXT, PK): UUIDv4 de la plantilla horaria.
- `measurement_point_id` (TEXT, NOT NULL, FK -> `measurement_points(id)` ON DELETE RESTRICT).
- `name` (TEXT, NOT NULL): Denominación del turno (ej: `Toma Matutina`, `Ronda Tarde`).
- `time_start` (TEXT, NOT NULL): Hora de apertura de ventana regular (`HH:MM:SS`).
- `time_end` (TEXT, NOT NULL): Hora de cierre de ventana regular (`HH:MM:SS`).
- `grace_period_minutes` (INTEGER, NOT NULL, DEFAULT 30): Margen de gracia posterior a `time_end` (configurable).
- `days_of_week_mask` (INTEGER, NOT NULL, DEFAULT 127): Máscara binaria de 7 bits (1=Lun ... 64=Dom; 127=Todos los días).
- `applies_on_holidays` (INTEGER, NOT NULL, DEFAULT 0): Obligatoriedad en festivos.
- `is_active` (INTEGER, NOT NULL, DEFAULT 1): `CHECK(is_active IN (0, 1))`.
- `created_by_user_id` (TEXT, NOT NULL, FK -> `users(id)` ON DELETE RESTRICT).
- `created_at_utc` (TEXT, NOT NULL, DEFAULT `(strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))`).
- *Restricciones:* `CHECK(time_start < time_end)`, `CHECK(grace_period_minutes >= 0)`, `CHECK(days_of_week_mask BETWEEN 1 AND 127)`.

#### 4.3.2. `calendar_exceptions` (Excepciones, Festivos y Mantenimientos)
- `id` (TEXT, PK): UUIDv4 de la excepción.
- `exception_date` (TEXT, NOT NULL): Fecha calendaria (`YYYY-MM-DD`).
- `facility_id` (TEXT, FK -> `facilities(id)` ON DELETE CASCADE): Nulo si es de alcance nacional.
- `area_id` (TEXT, FK -> `areas(id)` ON DELETE CASCADE): Nulo si aplica a toda la sede.
- `measurement_point_id` (TEXT, FK -> `measurement_points(id)` ON DELETE CASCADE): Nulo si aplica a toda el área.
- `exception_type` (TEXT, NOT NULL): `CHECK(exception_type IN ('NATIONAL_HOLIDAY', 'REGIONAL_HOLIDAY', 'PLANNED_MAINTENANCE', 'TEMPORARY_CLOSURE', 'SPECIAL_OPERATION'))`.
- `is_operating` (INTEGER, NOT NULL): 1=Requiere toma, 0=Exonerado de toma.
- `reason` (TEXT, NOT NULL): Motivo normativo o técnico (ej: `Ley 51 de 1983 - San José`, `Mantenimiento Preventivo Anual`).
- `created_at_utc` (TEXT, NOT NULL, DEFAULT `(strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))`).
- *Restricción de unicidad de excepción:* `UNIQUE(exception_date, facility_id, area_id, measurement_point_id)`.

#### 4.3.3. `scheduled_obligations` (Instancias Concretas de Obligación)
- `id` (TEXT, PK): UUIDv4 de la obligación generada.
- `measurement_point_id` (TEXT, NOT NULL, FK -> `measurement_points(id)` ON DELETE RESTRICT).
- `schedule_template_id` (TEXT, NOT NULL, FK -> `schedule_templates(id)` ON DELETE RESTRICT).
- `scheduled_date` (TEXT, NOT NULL): Fecha de programación (`YYYY-MM-DD`).
- `window_start_utc` (TEXT, NOT NULL): Timestamp UTC de apertura regular.
- `window_end_utc` (TEXT, NOT NULL): Timestamp UTC de cierre regular.
- `grace_end_utc` (TEXT, NOT NULL): Timestamp UTC de límite de tolerancia extemporánea.
- `status` (TEXT, NOT NULL, DEFAULT 'pending'): `CHECK(status IN ('pending', 'fulfilled_ontime', 'fulfilled_late', 'overdue', 'omitted_justified', 'cancelled', 'suspended'))`.
- `reading_id` (TEXT, UNIQUE, FK -> `measurement_readings(id)` ON DELETE RESTRICT).
- `justification_id` (TEXT, UNIQUE, FK -> `omission_justifications(id)` ON DELETE RESTRICT).
- `cancellation_reason` (TEXT): Causa documentada al pasar a `cancelled` o `suspended` por mantenimiento o excepción.
- `created_at_utc` (TEXT, NOT NULL, DEFAULT `(strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))`).
- *Exclusividad mutua:* `CONSTRAINT chk_exclusive_resolution CHECK (NOT (reading_id IS NOT NULL AND justification_id IS NOT NULL))`.
- *Idempotencia de generación:* `UNIQUE(measurement_point_id, schedule_template_id, scheduled_date)`.

### 4.4. Dominio de Operación y Control de Lecturas

#### 4.4.1. `measurement_readings` (Lecturas Físicas Inmutables)
- `id` (TEXT, PK): UUIDv4 de la lectura física.
- `measurement_point_id` (TEXT, NOT NULL, FK -> `measurement_points(id)` ON DELETE RESTRICT).
- `obligation_id` (TEXT, UNIQUE, FK -> `scheduled_obligations(id)` ON DELETE RESTRICT): Nulo si es extraordinaria o importada de 001.
- `reading_origin` (TEXT, NOT NULL): `CHECK(reading_origin IN ('SCHEDULED', 'EXTRAORDINARY', 'LEGACY_IMPORT'))`.
- `taken_at_utc` (TEXT, NOT NULL): Momento exacto de toma en UTC.
- `raw_temperature` (REAL, NOT NULL): Valor térmico directo medido por el sensor (°C).
- `applied_offset` (REAL, DEFAULT NULL): Corrección instrumental aplicada ($\Delta T$). **Admite NULL cuando la calibración es desconocida**.
- `final_temperature` (REAL, NOT NULL): Temperatura corregida: $T_{\text{final}} = T_{\text{raw}} + \text{COALESCE}(\text{applied\_offset}, 0.0)$.
- `calibration_id` (TEXT, FK -> `calibration_records(id)` ON DELETE RESTRICT): Nulo si no existía calibración al momento de la toma.
- `calibration_status` (TEXT, NOT NULL): `CHECK(calibration_status IN ('ACTIVE_VALID', 'EXPIRED', 'UNDOCUMENTED'))`.
- `temperature_range_id` (TEXT, FK -> `temperature_ranges(id)` ON DELETE RESTRICT): Versión de rango evaluada en la fecha de toma.
- `thermal_evaluation` (TEXT, NOT NULL): `CHECK(thermal_evaluation IN ('OPTIMAL', 'WARNING_LOW', 'WARNING_HIGH', 'CRITICAL_LOW', 'CRITICAL_HIGH', 'UNRATED'))`.
- `notes` (TEXT): Anotaciones del operario al registrar.
- `taken_by_user_id` (TEXT, NOT NULL, FK -> `users(id)` ON DELETE RESTRICT).
- `created_at_utc` (TEXT, NOT NULL, DEFAULT `(strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))`).
- *Columnas de preservación de borrado lógico histórico (001):*
  - `legacy_source_id` (TEXT): ID original en la tabla `temperature_records` de 001.
  - `legacy_is_deleted` (INTEGER, NOT NULL, DEFAULT 0): `CHECK(legacy_is_deleted IN (0, 1))`.
  - `legacy_deleted_at_utc` (TEXT, DEFAULT NULL): Fecha original de eliminación en 001.
  - `legacy_deleted_by_user_id` (TEXT, DEFAULT NULL, FK -> `users(id)` ON DELETE RESTRICT): Usuario que eliminó en 001.
  - `legacy_deletion_reason` (TEXT, DEFAULT NULL): Causa original de eliminación registrada en 001.
- *Restricción de origen y obligación:* `CONSTRAINT chk_reading_origin_obligation CHECK ((reading_origin = 'SCHEDULED' AND obligation_id IS NOT NULL) OR (reading_origin IN ('EXTRAORDINARY', 'LEGACY_IMPORT') AND obligation_id IS NULL))`.
- *Inmutabilidad absoluta:* Protegida por triggers `trg_prevent_direct_update_readings` y `trg_prevent_delete_readings`.

#### 4.4.2. `measurement_corrections` (Historial y Aprobación de Correcciones)
- `id` (TEXT, PK): UUIDv4 de la corrección.
- `reading_id` (TEXT, NOT NULL, FK -> `measurement_readings(id)` ON DELETE RESTRICT).
- `correction_sequence` (INTEGER, NOT NULL): Consecutivo de corrección (1, 2, ...).
- `previous_final_temp` (REAL, NOT NULL): Temperatura antes del cambio.
- `corrected_final_temp` (REAL, NOT NULL): Nueva temperatura corregida propuesta.
- `reason` (TEXT, NOT NULL): Justificación formal obligatoria (mínimo 10 caracteres).
- `status` (TEXT, NOT NULL, DEFAULT 'APPROVED'): `CHECK(status IN ('PENDING_APPROVAL', 'APPROVED', 'REJECTED'))`.
- `requested_by_user_id` (TEXT, NOT NULL, FK -> `users(id)` ON DELETE RESTRICT).
- `requested_at_utc` (TEXT, NOT NULL, DEFAULT `(strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))`).
- `approved_by_user_id` (TEXT, FK -> `users(id)` ON DELETE RESTRICT): Obligatorio cuando pasa a `APPROVED`.
- `approved_at_utc` (TEXT): Timestamp de aprobación.
- `rejection_reason` (TEXT): Justificación en caso de rechazo.
- *Restricciones:* `UNIQUE(reading_id, correction_sequence)`, `CHECK(length(reason) >= 10)`.

#### 4.4.3. `omission_justifications` (Justificaciones de No Toma)
- `id` (TEXT, PK): UUIDv4 de la justificación.
- `obligation_id` (TEXT, NOT NULL, UNIQUE, FK -> `scheduled_obligations(id)` ON DELETE RESTRICT).
- `omission_reason_type` (TEXT, NOT NULL): `CHECK(omission_reason_type IN ('POWER_OUTAGE', 'PHYSICAL_IMPOSSIBILITY', 'STAFF_EMERGENCY', 'EQUIPMENT_UNDER_MAINTENANCE', 'FACILITY_CLOSED', 'OTHER'))`.
- `reason` (TEXT, NOT NULL): Justificación fáctica detallada (mínimo 10 caracteres).
- `justified_by_user_id` (TEXT, NOT NULL, FK -> `users(id)` ON DELETE RESTRICT).
- `justified_at_utc` (TEXT, NOT NULL, DEFAULT `(strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))`).
- *Restricción CHECK:* `CHECK(length(reason) >= 10)`.

### 4.5. Dominio de Calidad e Incidencias

#### 4.5.1. `incidents` (Desviaciones Térmicas y Anomalías Operativas)
- `id` (TEXT, PK): UUIDv4 de la incidencia.
- `measurement_point_id` (TEXT, NOT NULL, FK -> `measurement_points(id)` ON DELETE RESTRICT).
- `reading_id` (TEXT, FK -> `measurement_readings(id)` ON DELETE RESTRICT): Nulo si es avería no ligada a una lectura.
- `incident_type` (TEXT, NOT NULL): `CHECK(incident_type IN ('THERMAL_DEVIATION_CRITICAL', 'THERMAL_DEVIATION_WARNING', 'EXPIRED_CALIBRATION_USAGE', 'CONSECUTIVE_OMISSIONS', 'EQUIPMENT_FAILURE'))`.
- `severity` (TEXT, NOT NULL): `CHECK(severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL'))`.
- `description` (TEXT, NOT NULL): Detalle fáctico de la desviación detectada.
- `status` (TEXT, NOT NULL, DEFAULT 'OPEN'): `CHECK(status IN ('OPEN', 'INVESTIGATING', 'ACTION_REQUIRED', 'RESOLVED', 'CLOSED_VERIFIED'))`.
- `reported_by_user_id` (TEXT, NOT NULL, FK -> `users(id)` ON DELETE RESTRICT).
- `reported_at_utc` (TEXT, NOT NULL, DEFAULT `(strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))`).
- `closed_by_user_id` (TEXT, FK -> `users(id)` ON DELETE RESTRICT).
- `closed_at_utc` (TEXT): Fecha/hora de cierre.
- `closure_summary` (TEXT): Conclusiones de calidad del cierre.

#### 4.5.2. `corrective_actions` (Acciones Correctivas y Preventivas - CAPA)
- `id` (TEXT, PK): UUIDv4 de la acción correctiva.
- `incident_id` (TEXT, NOT NULL, FK -> `incidents(id)` ON DELETE RESTRICT).
- `action_type` (TEXT, NOT NULL): `CHECK(action_type IN ('IMMEDIATE_CONTAINMENT', 'EQUIPMENT_REGULATION', 'PHYSICAL_RELOCATION', 'BIOLOGICAL_DISPOSAL', 'TECHNICAL_MAINTENANCE', 'SENSOR_RECALIBRATION'))`.
- `description` (TEXT, NOT NULL): Procedimiento técnico ejecutado.
- `executed_by_user_id` (TEXT, NOT NULL, FK -> `users(id)` ON DELETE RESTRICT).
- `executed_at_utc` (TEXT, NOT NULL): Momento de ejecución.
- `verified_by_user_id` (TEXT, FK -> `users(id)` ON DELETE RESTRICT): Validador institucional.
- `verified_at_utc` (TEXT): Momento de verificación.
- `is_effective` (INTEGER, DEFAULT NULL): `CHECK(is_effective IN (0, 1))`.
- `created_at_utc` (TEXT, NOT NULL, DEFAULT `(strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))`).

### 4.6. Dominio de Cierres Mensuales y Aseguramiento Forense

#### 4.6.1. `monthly_closure_periods` (Períodos Mensuales de Control)
- `id` (TEXT, PK): UUIDv4 del período mensual.
- `measurement_point_id` (TEXT, NOT NULL, FK -> `measurement_points(id)` ON DELETE RESTRICT).
- `year` (INTEGER, NOT NULL): Año calendario (ej: `2026`).
- `month` (INTEGER, NOT NULL): Mes calendario (1 a 12).
- `status` (TEXT, NOT NULL, DEFAULT 'OPEN'): `CHECK(status IN ('OPEN', 'UNDER_REVIEW', 'CLOSED', 'REOPENED'))`.
- `current_version_number` (INTEGER, NOT NULL, DEFAULT 0): Versión vigente del acta.
- `created_at_utc` (TEXT, NOT NULL, DEFAULT `(strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))`).
- *Restricciones:* `UNIQUE(measurement_point_id, year, month)`, `CHECK(month BETWEEN 1 AND 12)`.

#### 4.6.2. `monthly_closure_versions` (Actas de Cierre Inmutables)
- `id` (TEXT, PK): UUIDv4 de la versión del acta de cierre.
- `period_id` (TEXT, NOT NULL, FK -> `monthly_closure_periods(id)` ON DELETE RESTRICT).
- `version_number` (INTEGER, NOT NULL): Consecutivo de versión (1, 2, ...).
- `total_obligations` (INTEGER, NOT NULL): Total de obligaciones programadas en el mes.
- `total_fulfilled_ontime` (INTEGER, NOT NULL): Tomas realizadas en ventana regular.
- `total_fulfilled_late` (INTEGER, NOT NULL): Tomas realizadas en margen de gracia.
- `total_omitted` (INTEGER, NOT NULL): Obligaciones no cumplidas.
- `total_justified` (INTEGER, NOT NULL): Obligaciones omitidas con justificación formal.
- `compliance_percentage` (REAL, NOT NULL): Porcentaje de cumplimiento ($0.0$ a $100.0$).
- `total_thermal_deviations` (INTEGER, NOT NULL): Total de registros fuera de rango óptimo.
- `open_incidents_count` (INTEGER, NOT NULL): Conteo de incidencias pendientes de cierre.
- `readings_merkle_root_hash` (TEXT, NOT NULL): Hash raíz criptográfico de los registros del mes.
- `pdf_report_sha256` (TEXT, NOT NULL): Hash SHA-256 del informe oficial sellado en PDF.
- `pdf_attachment_id` (TEXT, FK -> `file_attachments(id)` ON DELETE RESTRICT): Enlace al archivo PDF en disco.
- `closed_by_user_id` (TEXT, NOT NULL, FK -> `users(id)` ON DELETE RESTRICT).
- `closed_at_utc` (TEXT, NOT NULL, DEFAULT `(strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))`).
- *Restricción de unicidad de versión:* `UNIQUE(period_id, version_number)`.

#### 4.6.3. `closure_reopenings` (Trazabilidad de Reaperturas Extraordinarias)
- `id` (TEXT, PK): UUIDv4 de la reapertura.
- `period_id` (TEXT, NOT NULL, FK -> `monthly_closure_periods(id)` ON DELETE RESTRICT).
- `previous_version_id` (TEXT, NOT NULL, FK -> `monthly_closure_versions(id)` ON DELETE RESTRICT).
- `justification` (TEXT, NOT NULL): Causa regulatoria o legal de la reapertura (mínimo 15 caracteres).
- `authorized_by_user_id` (TEXT, NOT NULL, FK -> `users(id)` ON DELETE RESTRICT).
- `reopened_at_utc` (TEXT, NOT NULL, DEFAULT `(strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))`).
- *Restricción CHECK:* `CHECK(length(justification) >= 15)`.

### 4.7. Dominio de Seguridad y Usuarios

#### 4.7.1. `users` (Usuarios y Credenciales)
- `id` (TEXT, PK): UUIDv4 del usuario.
- `username` (TEXT, NOT NULL, UNIQUE): Nombre de usuario institucional.
- `full_name` (TEXT, NOT NULL): Nombre y apellidos completos.
- `email` (TEXT): Correo institucional.
- `password_hash` (TEXT, NOT NULL): Hash seguro **Argon2id** (OWASP: 64MB memoria, 3 iteraciones, 4 hilos paralelos). Prohibido SHA-256 plano.
- `role` (TEXT, NOT NULL): `CHECK(role IN ('SUPERADMIN', 'ADMINISTRATOR', 'OPERATOR_IN_CHARGE', 'AUDITOR', 'HISTORICAL_UNKNOWN_ROLE'))`.
- `is_active` (INTEGER, NOT NULL, DEFAULT 1): `CHECK(is_active IN (0, 1))`.
- `must_change_password` (INTEGER, NOT NULL, DEFAULT 0).
- `failed_login_attempts` (INTEGER, NOT NULL, DEFAULT 0): Contador de fallos consecutivos para bloqueo por fuerza bruta (incorporado en migración 003).
- `locked_until_utc` (TEXT, DEFAULT NULL): Timestamp límite de bloqueo temporal tras 5 fallos (incorporado en migración 003).
- `password_changed_at_utc` (TEXT, DEFAULT NULL): Momento de última actualización de clave para invalidación de sesiones (incorporado en migración 003).
- `created_at_utc` (TEXT, NOT NULL, DEFAULT `(strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))`).
- `last_login_utc` (TEXT): Última sesión iniciada.

#### 4.7.2. `historical_unresolved_accounts` (Cuarentena de Cuentas Anómalas) — **[Migración 003]**
- `user_id` (TEXT, PK, FK -> `users(id)` ON DELETE RESTRICT): Usuario en cuarentena. La regla `ON DELETE RESTRICT` impide la eliminación física silenciosa del usuario.
- `original_role_value` (TEXT): Valor literal del rol histórico previo a la migración 003.
- `quarantine_reason` (TEXT, NOT NULL): Causa de aislamiento ('Rol no reconocido durante migración 003').
- `flagged_at_utc` (TEXT, NOT NULL, DEFAULT `(strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))`).
- `resolved_by_user_id` (TEXT, FK -> `users(id)` ON DELETE RESTRICT): Superadministrador que remedia.
- `resolved_at_utc` (TEXT): Momento de resolución y asignación de rol canónico.
- `resolution_notes` (TEXT): Justificación administrativa del dictamen.

#### 4.7.3. `user_sessions` (Catálogo Persistente de Sesiones) — **[Tabla 25 — Migración 003]**
- `id` (TEXT, PK): UUIDv4 de la sesión.
- `user_id` (TEXT, NOT NULL, FK -> `users(id)` ON DELETE RESTRICT): La regla `ON DELETE RESTRICT` impide la eliminación física del usuario mientras existan registros de sesiones. La desactivación ordinaria se realiza mediante `is_active = 0`.
- `session_token_hash` (TEXT, NOT NULL, UNIQUE): Hash SHA-256 del token opaco CSPRNG de 32 bytes (el token original nunca se almacena en disco).
- `created_at_utc` (TEXT, NOT NULL, DEFAULT `(strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))`).
- `last_activity_utc` (TEXT, NOT NULL, DEFAULT `(strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))`).
- `expires_at_utc` (TEXT, NOT NULL): Límite absoluto de sesión (8 horas continuas).
- `idle_expires_at_utc` (TEXT, NOT NULL): Límite por inactividad (15 minutos sin llamadas IPC).
- `is_revoked` (INTEGER, NOT NULL, DEFAULT 0): `CHECK(is_revoked IN (0, 1))`.
- `revoked_reason` (TEXT, DEFAULT NULL): Causa de expiración o terminación ('MANUAL_LOGOUT', 'IDLE_TIMEOUT', 'ABSOLUTE_TIMEOUT', 'USER_DEACTIVATED', 'PASSWORD_CHANGED', 'ADMIN_REVOCATION', 'SYSTEM_SHUTDOWN', 'ORPHANED_UNEXPECTED_SHUTDOWN').
- `client_machine_name` (TEXT): Nombre de la estación de trabajo física.
- `os_user_name` (TEXT): Nombre de usuario de red o Windows local.

#### 4.7.4. `user_role_history_log` (Trazabilidad y Transformación Histórica de Roles) — **[Tabla 26 — Migración 003]**
- `id` (TEXT, PK): Identificador único del registro de transformación (`role-log-<user_id>`).
- `user_id` (TEXT, NOT NULL, FK -> `users(id)` ON DELETE RESTRICT): Usuario transformado u homologado.
- `original_role_value` (TEXT): Valor histórico literal exacto ('superadmin', 'supervisor', 'operator', 'auditor', o valores anómalos/nulos) antes de aplicar la migración.
- `canonical_role_assigned` (TEXT, NOT NULL): Rol institucional asignado ('SUPERADMIN', 'ADMINISTRATOR', 'OPERATOR_IN_CHARGE', 'AUDITOR', 'HISTORICAL_UNKNOWN_ROLE').
- `migration_version` (TEXT, NOT NULL, DEFAULT '003_auth_security_subsystem'): Identificador de la migración que ejecutó la transformación.
- `transformation_status` (TEXT, NOT NULL): `CHECK(transformation_status IN ('HOMOLOGATED', 'QUARANTINED'))`.
- `details` (TEXT): Explicación técnica de la transformación efectuada.
- `transformed_at_utc` (TEXT, NOT NULL, DEFAULT `(strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))`).

#### 4.7.5. `system_configuration` (Configuración e Inicialización Irreversible) — **[Migración 003]**
- `key` (TEXT, PK): Nombre del parámetro ('system_bootstrap_completed', etc.).
- `value` (TEXT, NOT NULL): Valor configurado.
- `is_locked` (INTEGER, NOT NULL, DEFAULT 0): `CHECK(is_locked IN (0, 1))`.
- `created_at_utc` (TEXT, NOT NULL, DEFAULT `(strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))`).
- `updated_at_utc` (TEXT, NOT NULL, DEFAULT `(strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))`).
- *Inmutabilidad absoluta:* Protegida por triggers `trg_protect_locked_system_configuration` y `trg_prevent_delete_locked_system_configuration` que abortan `UPDATE` y `DELETE` si `is_locked = 1`.

#### 4.7.6. `user_area_scopes` (Alcance Operativo de Usuarios)
- `id` (TEXT, PK): UUIDv4 del alcance.
- `user_id` (TEXT, NOT NULL, FK -> `users(id)` ON DELETE CASCADE).
- `facility_id` (TEXT, NOT NULL, FK -> `facilities(id)` ON DELETE CASCADE).
- `area_id` (TEXT, FK -> `areas(id)` ON DELETE CASCADE): Nulo significa alcance general en toda la sede.
- `can_measure` (INTEGER, NOT NULL, DEFAULT 1): Permiso de registro de temperaturas.
- `can_justify` (INTEGER, NOT NULL, DEFAULT 0): Permiso de registro de justificaciones.
- `can_audit` (INTEGER, NOT NULL, DEFAULT 0): Permiso de consulta y emisión de actas.
- *Restricción compuesta:* `UNIQUE(user_id, facility_id, area_id)`.

### 4.8. Dominio de Auditoría Forense, Adjuntos y Respaldo

#### 4.8.1. `audit_trail` (Bitácora Append-Only Criptográfica)
- `sequence_number` (INTEGER, PRIMARY KEY AUTOINCREMENT): Consecutivo físico monotónico. Única clave primaria física en SQLite.
- `id` (TEXT, NOT NULL, UNIQUE): UUIDv4 único del evento para referencias lógicas externas.
- `timestamp_utc` (TEXT, NOT NULL, DEFAULT `(strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))`).
- `user_id` (TEXT, FK -> `users(id)` ON DELETE RESTRICT): Nulo únicamente para eventos del sistema en arranque.
- `action` (TEXT, NOT NULL): Verbo operativo (`CREATE`, `UPDATE`, `LOGIN`, `SHUTDOWN`, `RESTORE`, etc.).
- `entity_type` (TEXT, NOT NULL): Nombre de la entidad afectada.
- `entity_id` (TEXT, NOT NULL): Identificador de la fila modificada.
- `previous_state_json` (TEXT): JSON canónico de estado anterior (nulo en creación).
- `new_state_json` (TEXT): JSON canónico de nuevo estado (nulo en eliminación lógica).
- `reason` (TEXT): Justificación del cambio cuando aplique.
- `ip_address` (TEXT): Dirección IP o identificador de estación local.
- `client_context_json` (TEXT): Contexto de ejecución (versión de TEMPERA, SO Windows).
- `previous_record_hash` (TEXT, NOT NULL): Hash SHA-256 del registro de auditoría con `sequence_number - 1`.
- `current_record_hash` (TEXT, NOT NULL): Hash SHA-256 de la combinación de hash previo y payload canónico.
- `event_origin` (TEXT, NOT NULL, DEFAULT 'SYSTEM_GENERATED_V2'): `CHECK(event_origin IN ('SYSTEM_GENERATED_V2', 'LEGACY_IMPORT'))`.
- *Inmutabilidad absoluta:* Protegida por triggers `trg_audit_trail_no_update` y `trg_audit_trail_no_delete`.

#### 4.8.2. `file_attachments` (Catálogo Centralizado de Archivos Adjuntos)
- `id` (TEXT, PK): UUIDv4 del archivo adjunto.
- `entity_type` (TEXT, NOT NULL): `CHECK(entity_type IN ('calibration_certificate', 'incident_evidence', 'monthly_closure_pdf', 'audit_export'))`.
- `entity_id` (TEXT, NOT NULL): UUID del registro propietario.
- `file_name` (TEXT, NOT NULL): Nombre original del archivo con extensión.
- `mime_type` (TEXT, NOT NULL): Tipo MIME validado por análisis de cabecera binaria (*magic bytes*) en Rust (`application/pdf`, `image/png`, `image/jpeg`).
- `file_size_bytes` (INTEGER, NOT NULL): Tamaño físico en bytes (máximo 10 MB por defecto).
- `sha256_checksum` (TEXT, NOT NULL): Checksum criptográfico SHA-256 del archivo físico en disco.
- `relative_storage_path` (TEXT, NOT NULL): Ruta relativa dentro del directorio de almacenamiento configurado.
- `uploaded_by_user_id` (TEXT, NOT NULL, FK -> `users(id)` ON DELETE RESTRICT).
- `uploaded_at_utc` (TEXT, NOT NULL, DEFAULT `(strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))`).
- `verification_status` (TEXT, NOT NULL, DEFAULT 'VERIFIED'): `CHECK(verification_status IN ('VERIFIED', 'MISSING', 'TAMPERED'))`.
- `last_verified_at_utc` (TEXT): Última verificación de integridad de disco.

#### 4.8.3. `backup_records` (Historial de Copias de Seguridad) — **[Tabla 23]**
- `id` (TEXT, PK): UUIDv4 del respaldo.
- `backup_path` (TEXT, NOT NULL): Ruta local donde se generó el archivo de respaldo (`.temperabak`).
- `backup_type` (TEXT, NOT NULL): `CHECK(backup_type IN ('FULL_ONLINE', 'SNAPSHOT', 'PRE_RESTORATION'))`.
- `sqlite_page_count` (INTEGER, NOT NULL): Número de páginas SQLite transferidas mediante SQLite Online Backup API.
- `checksum_sha256` (TEXT, NOT NULL): Checksum SHA-256 del archivo empaquetado.
- `attachments_count` (INTEGER, NOT NULL, DEFAULT 0): Cantidad de archivos adjuntos incluidos en el paquete.
- `status` (TEXT, NOT NULL): `CHECK(status IN ('SUCCESS', 'FAILED', 'VERIFIED'))`.
- `created_by_user_id` (TEXT, NOT NULL, FK -> `users(id)` ON DELETE RESTRICT).
- `created_at_utc` (TEXT, NOT NULL, DEFAULT `(strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))`).

#### 4.8.4. `restoration_records` (Auditoría de Eventos de Restauración) — **[Tabla 24]**
- `id` (TEXT, PK): UUIDv4 de la restauración.
- `backup_record_id` (TEXT, FK -> `backup_records(id)` ON DELETE SET NULL): Enlace al respaldo origen.
- `source_backup_path` (TEXT, NOT NULL): Ruta del archivo utilizado como fuente.
- `pre_restoration_backup_path` (TEXT, NOT NULL): Ruta de la copia de seguridad de salvaguarda creada automáticamente antes de sobrescribir la base de datos activa.
- `sqlite_integrity_check_passed` (INTEGER, NOT NULL): 1=Pasó `PRAGMA integrity_check = 'ok'`, 0=Falló.
- `attachments_verified_count` (INTEGER, NOT NULL, DEFAULT 0): Archivos adjuntos extraídos y validados con éxito.
- `attachments_failed_count` (INTEGER, NOT NULL, DEFAULT 0): Archivos adjuntos con discrepancia de hash o ausentes.
- `restored_by_user_id` (TEXT, NOT NULL, FK -> `users(id)` ON DELETE RESTRICT).
- `restored_at_utc` (TEXT, NOT NULL, DEFAULT `(strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))`).
- `notes` (TEXT): Observaciones técnicas del procedimiento.

---

## 5. Matriz Completa de Claves Foráneas, Restricciones e Índices

| Tabla | Claves Foráneas (FK) | Índices Únicos / Parciales | Restricciones CHECK / Triggers |
|---|---|---|---|
| `facilities` | Ninguna | `code` UNIQUE | `CHECK(length(code) >= 2)` |
| `areas` | `facility_id -> facilities(id)` | `UNIQUE(facility_id, code)` | `CHECK(is_active IN (0, 1))` |
| `equipment` | `facility_id -> facilities(id)` | `serial_number` UNIQUE | `CHECK(equipment_type IN (...))` |
| `equipment_location_history` | `equipment_id -> equipment(id)`<br>`area_id -> areas(id)`<br>`moved_by_user_id -> users(id)` | `uq_current_equipment_location`<br>(`assigned_to_utc IS NULL`) | Trigger anti-solapamiento de fechas por equipo |
| `measurement_points` | `equipment_id -> equipment(id)` | `code` UNIQUE | `CHECK(position_type IN (...))` |
| `temperature_ranges` | `measurement_point_id -> measurement_points(id)`<br>`created_by_user_id -> users(id)` | `uq_active_temp_range`<br>(`valid_to_utc IS NULL`) | `CHECK(min_critical <= min_warning < max_warning <= max_critical)`<br>Trigger anti-solapamiento de vigencias |
| `calibration_records` | `measurement_point_id -> measurement_points(id)`<br>`attachment_id -> file_attachments(id)`<br>`registered_by_user_id -> users(id)` | `uq_active_calibration_point`<br>(`is_currently_active = 1`) | `CHECK(valid_from_utc <= valid_until_utc)` |
| `schedule_templates` | `measurement_point_id -> measurement_points(id)`<br>`created_by_user_id -> users(id)` | Índice en `(measurement_point_id, is_active)` | `CHECK(time_start < time_end)`<br>`CHECK(days_of_week_mask BETWEEN 1 AND 127)` |
| `calendar_exceptions` | `facility_id -> facilities(id)`<br>`area_id -> areas(id)`<br>`measurement_point_id -> measurement_points(id)` | `UNIQUE(exception_date, facility_id, area_id, measurement_point_id)` | `CHECK(exception_type IN (...))` |
| `scheduled_obligations` | `measurement_point_id -> measurement_points(id)`<br>`schedule_template_id -> schedule_templates(id)`<br>`reading_id -> measurement_readings(id)`<br>`justification_id -> omission_justifications(id)` | `UNIQUE(point_id, template_id, scheduled_date)`<br>`reading_id` UNIQUE<br>`justification_id` UNIQUE | `CHECK (NOT (reading_id IS NOT NULL AND justification_id IS NOT NULL))` |
| `measurement_readings` | `measurement_point_id -> measurement_points(id)`<br>`obligation_id -> scheduled_obligations(id)`<br>`calibration_id -> calibration_records(id)`<br>`temperature_range_id -> temperature_ranges(id)`<br>`taken_by_user_id -> users(id)`<br>`legacy_deleted_by_user_id -> users(id)` | `obligation_id` UNIQUE (si no es nulo)<br>Índice en `(measurement_point_id, taken_at_utc)` | `CHECK((origin='SCHEDULED' AND obligation_id IS NOT NULL) OR (origin!='SCHEDULED' AND obligation_id IS NULL))`<br>Triggers anti-UPDATE y anti-DELETE |
| `measurement_corrections` | `reading_id -> measurement_readings(id)`<br>`requested_by_user_id -> users(id)`<br>`approved_by_user_id -> users(id)` | `UNIQUE(reading_id, correction_sequence)` | `CHECK(length(reason) >= 10)`<br>Trigger que impide modificar metadatos estructurales de la lectura |
| `omission_justifications` | `obligation_id -> scheduled_obligations(id)`<br>`justified_by_user_id -> users(id)` | `obligation_id` UNIQUE | `CHECK(length(reason) >= 10)` |
| `incidents` | `measurement_point_id -> measurement_points(id)`<br>`reading_id -> measurement_readings(id)`<br>`reported_by_user_id -> users(id)`<br>`closed_by_user_id -> users(id)` | Índice en `(measurement_point_id, status)` | `CHECK(severity IN (...))` |
| `corrective_actions` | `incident_id -> incidents(id)`<br>`executed_by_user_id -> users(id)`<br>`verified_by_user_id -> users(id)` | Índice en `incident_id` | `CHECK(length(description) >= 10)` |
| `monthly_closure_periods` | `measurement_point_id -> measurement_points(id)` | `UNIQUE(measurement_point_id, year, month)` | `CHECK(month BETWEEN 1 AND 12)` |
| `monthly_closure_versions` | `period_id -> monthly_closure_periods(id)`<br>`pdf_attachment_id -> file_attachments(id)`<br>`closed_by_user_id -> users(id)` | `UNIQUE(period_id, version_number)` | Hash Merkle y PDF SHA-256 NOT NULL |
| `closure_reopenings` | `period_id -> monthly_closure_periods(id)`<br>`previous_version_id -> monthly_closure_versions(id)`<br>`authorized_by_user_id -> users(id)` | Índice en `period_id` | `CHECK(length(justification) >= 15)` |
| `users` | Ninguna | `username` UNIQUE | `CHECK(role IN (...))` |
| `user_area_scopes` | `user_id -> users(id)`<br>`facility_id -> facilities(id)`<br>`area_id -> areas(id)` | `UNIQUE(user_id, facility_id, area_id)` | `CHECK(can_measure IN (0, 1))` |
| `audit_trail` | `user_id -> users(id)` | `id` UNIQUE | Hashes SHA-256 encadenados<br>Triggers anti-UPDATE y anti-DELETE |
| `file_attachments` | `uploaded_by_user_id -> users(id)` | `sha256_checksum` index | `CHECK(file_size_bytes <= 10485760)` |
| `backup_records` | `created_by_user_id -> users(id)` | `checksum_sha256` index | `CHECK(status IN (...))` |
| `restoration_records` | `backup_record_id -> backup_records(id)`<br>`restored_by_user_id -> users(id)` | Índice en `backup_record_id` | `CHECK(sqlite_integrity_check_passed IN (0, 1))` |

---

## 6. Solución Concreta a Dependencias Circulares en SQLite

Se documenta la solución técnica exacta para la relación mutua entre `scheduled_obligations` y `measurement_readings` bajo `PRAGMA foreign_keys = ON;`.

### 6.1. Claves Foráneas Involucradas
1. `measurement_readings.obligation_id REFERENCES scheduled_obligations(id)`
2. `scheduled_obligations.reading_id REFERENCES measurement_readings(id)`

### 6.2. Carácter Inmediato y Orden de Ejecución
En SQLite las claves foráneas son inmediatas por defecto. La relación **no requiere** `DEFERRABLE INITIALLY DEFERRED` debido al siguiente flujo estrictamente secuencial y transaccional:

1. **Fase de Generación de la Obligación (Planificación):**
   - El motor de horarios inserta en `scheduled_obligations`:
     ```sql
     INSERT INTO scheduled_obligations (id, measurement_point_id, schedule_template_id, scheduled_date, status, reading_id)
     VALUES ('OBL-001', 'PT-01', 'SCH-01', '2026-11-25', 'pending', NULL);
     ```
   - Como `reading_id` es `NULL`, SQLite no evalúa clave foránea. La fila se inserta de inmediato.
2. **Fase de Registro de Medición Física (Operación):**
   - Cuando el operador registra la temperatura en la interfaz, el backend en Rust abre una transacción atómica:
     ```sql
     BEGIN IMMEDIATE TRANSACTION;
     ```
   - **Paso A (Insertar lectura):**
     ```sql
     INSERT INTO measurement_readings (
         id, measurement_point_id, obligation_id, reading_origin, 
         taken_at_utc, raw_temperature, applied_offset, final_temperature, 
         calibration_status, thermal_evaluation, taken_by_user_id
     ) VALUES (
         'READ-999', 'PT-01', 'OBL-001', 'SCHEDULED', 
         '2026-11-25T08:15:00Z', 4.5, 0.2, 4.7, 
         'ACTIVE_VALID', 'OPTIMAL', 'USER-01'
     );
     ```
     *Validación:* `'OBL-001'` ya existe en `scheduled_obligations`. La clave foránea `obligation_id` es **100% válida e inmediata**.
   - **Paso B (Enlazar lectura en obligación):**
     ```sql
     UPDATE scheduled_obligations 
     SET reading_id = 'READ-999', status = 'fulfilled_ontime'
     WHERE id = 'OBL-001' AND status = 'pending';
     ```
     *Validación:* `'READ-999'` ya fue insertada en el Paso A dentro de la misma transacción. La clave foránea `reading_id` es **100% válida e inmediata**.
   - **Paso C (Confirmación):**
     ```sql
     COMMIT;
     ```
3. **Comportamiento ante Errores y Rollback:**
   - Si el Paso A o el Paso B fallan (por ejemplo, violación de CHECK, conflicto de bloqueo o apagado intempestivo), SQLite ejecuta `ROLLBACK;`.
   - Ni la lectura queda guardada sin obligación, ni la obligación queda marcada como satisfecha sin lectura física verificable.
   - La estrategia opera con total compatibilidad bajo `PRAGMA foreign_keys = ON;`.

---

## 7. Metrología: Calibración Desconocida, Offset y Prevención de Doble Corrección

Para evitar confusiones metrológicas entre un error nulo verificado y la falta de información, se formula la siguiente regla técnica:

### 7.1. Distinción Categórica de Tres Estados Metrológicos
1. **Offset Documentado Igual a Cero ($\Delta T = 0.0$):**
   - `calibration_id IS NOT NULL`
   - `calibration_status = 'ACTIVE_VALID'`
   - `applied_offset = 0.0`
   - *Significado Metrológico:* Existe un certificado emitido por laboratorio acreditado que certifica que el error instrumental del sensor es menor al umbral de incertidumbre, fijándose en $0.0^\circ\text{C}$.
   - $T_{\text{final}} = T_{\text{raw}} + 0.0 = T_{\text{raw}}$.
2. **Offset Documentado Diferente de Cero ($\Delta T \ne 0.0$):**
   - `calibration_id IS NOT NULL`
   - `calibration_status = 'ACTIVE_VALID'` (o `'EXPIRED'`)
   - `applied_offset = 0.3` (ejemplo)
   - *Significado Metrológico:* Certificado metrológico vigente determina un sesgo instrumental de $+0.3^\circ\text{C}$ que debe corregirse algebraicamente.
   - $T_{\text{final}} = T_{\text{raw}} + \Delta T$.
3. **Offset Desconocido (`NULL`):**
   - `calibration_id IS NULL`
   - `calibration_status = 'UNDOCUMENTED'`
   - `applied_offset IS NULL`
   - *Significado Metrológico:* El sensor no posee calibración documentada en el sistema. **Bajo ninguna circunstancia se asume 0.0 como sustituto de un dato ausente**. El offset es formalmente desconocido (`NULL`).
   - $T_{\text{final}} = T_{\text{raw}}$ (se evalúa la lectura cruda directamente y el sistema emite alerta metrológica obligatoria).

### 7.2. Cálculo y Prevención de Doble Corrección
- `raw_temperature` almacena el valor leído en el display del termómetro.
- `applied_offset` almacena el valor de corrección aplicado en el momento de la toma (`REAL DEFAULT NULL`).
- `final_temperature` se almacena como $T_{\text{raw}} + \text{COALESCE}(\text{applied\_offset}, 0.0)$.
- En todas las vistas y reportes, el valor de $T_{\text{final}}$ es de lectura directa: **jamás se recalcula sumando nuevamente el offset**, impidiendo la aplicación duplicada del factor de corrección.

---

## 8. Preservación Fidedigna de Datos Históricos con Eliminación Lógica

El análisis físico de `001_initial_schema.sql` confirmó que la tabla `temperature_records` poseía columnas nativas de *soft-delete*: `is_deleted`, `deletion_reason`, `deleted_by_user_id` y `deleted_at`.

### 8.1. Estructura de Columnas Nativas en `measurement_readings`
Para no degradar información forense ni esconderla en campos de texto libre (`notes`), la tabla `measurement_readings` incorpora columnas formales de primer nivel:

```sql
legacy_source_id           TEXT,                          -- ID original en 001
legacy_is_deleted          INTEGER NOT NULL DEFAULT 0,    -- 1 si estaba eliminado en 001, 0 si estaba activo
legacy_deleted_at_utc      TEXT DEFAULT NULL,             -- Fecha original de borrado en 001
legacy_deleted_by_user_id  TEXT DEFAULT NULL,             -- Usuario original que borró en 001
legacy_deletion_reason     TEXT DEFAULT NULL              -- Causa declarada de eliminación en 001
```

### 8.2. Mecanismo de Consulta Segura (Separación de Vistas)
1. **Vista Operativa y de Cumplimiento Regulatorio (`v_current_measurement_readings`):**
   - Incluye la cláusula: `WHERE r.legacy_is_deleted = 0`.
   - Garantiza que los cálculos de cumplimiento mensual, gráficas de tendencia y actas oficiales no se distorsionen con registros que los supervisores del sistema anterior eliminaron.
2. **Vista Forense y de Auditoría de Borrados (`v_historical_deleted_readings`):**
   - Incluye la cláusula: `WHERE r.legacy_is_deleted = 1`.
   - Permite a los inspectores sanitarios y auditores consultar de manera transparente qué registros fueron descartados en el pasado, cuándo, por quién y bajo qué justificación.

---

## 9. Mantenimiento y Obligaciones: Matriz de los 6 Escenarios

Para evitar alteraciones silenciosas del historial de cumplimiento o borrado de obligaciones, se definen taxativamente los comportamientos ante eventos de mantenimiento:

| Escenario | Condición Temporal | Estado Resultante de la Obligación | Registro en Historial | Efecto en Cumplimiento Mensual |
|---|---|---|---|---|
| **1. Mantenimiento antes de generar obligaciones** | La excepción en `calendar_exceptions` existe antes de que el motor genere el mes. | Las obligaciones se generan directamente en estado `cancelled` con `cancellation_reason = 'Mantenimiento Preventivo Programado (Excepción ID)'`. | Queda la fila registrada con sus ventanas horarias originales. | Se excluye del total de obligaciones exigibles ($N_{\text{total}}$). No computa como omisión. |
| **2. Mantenimiento después de generar obligaciones** | Las obligaciones estaban generadas en `pending` y se registra un mantenimiento. | Las obligaciones comprendidas en el intervalo transicionan de `pending` a `suspended` (si el mantenimiento está en curso) o `cancelled`. | Se actualiza `status` y se documenta `cancellation_reason`. Ninguna fila se borra. | Se excluyen del total de obligaciones exigibles a partir de la fecha de suspensión. |
| **3. Obligación vencida antes del mantenimiento** | La obligación ya estaba en `overdue` (expiró su ventana de gracia) antes del registro. | La obligación **permanece en `overdue`**. No se muta automáticamente a `cancelled`. | Se preserva el atraso. Si la avería causó la omisión, el supervisor registra en `omission_justifications` el motivo `EQUIPMENT_UNDER_MAINTENANCE`. | Transiciona a `omitted_justified`. Computa como obligación exigible justificada formalmente. |
| **4. Lectura tomada antes del mantenimiento** | La obligación ya estaba satisfecha (`fulfilled_ontime` o `fulfilled_late`) antes del reporte. | La obligación **permanece intacta en su estado cumplido**. | La lectura y su enlace se preservan 100% inalterados. | Computa como toma exitosa cumplida. |
| **5. Mantenimiento cancelado** | Se programó mantenimiento pero finalmente no se ejecutó. | Si la ventana horaria aún no ha expirado, transiciona de `suspended` o `cancelled` nuevamente a `pending`. | Queda registrado en la bitácora de auditoría el evento de reactivación. | Vuelve a ser exigible para el operario. Si ya expiró la ventana, pasa a `overdue`. |
| **6. Mantenimiento ampliado o finalizado antes** | Si finaliza antes: se cierra la excepción y las obligaciones futuras vuelven a `pending`. Si se amplía: las obligaciones que caen en la prórroga transicionan a `cancelled`. | Transición dinámica de estados documentada con timestamp de auditoría. | Historial completo de cambios conservado en `scheduled_obligations` y `audit_trail`. | Ajusta con exactitud matemática el divisor de cumplimiento mensual. |

---

## 10. Auditoría Forense: Clasificación Histórica, Garantías y Límites en Windows

### 10.1. Clasificación por Origen de Evento
La tabla `audit_trail` incorpora la columna:
`event_origin TEXT NOT NULL CHECK(event_origin IN ('SYSTEM_GENERATED_V2', 'LEGACY_IMPORT'))`.

### 10.2. Garantías y Límites del Encadenamiento Criptográfico SHA-256

- **Lo que SÍ garantiza:**
  - **Detección de modificaciones:** Permite detectar si cualquier campo protegido de un registro existente fue alterado directamente en la base de datos (por ejemplo, mediante SQLite CLI, DB Browser u otra herramienta externa).
  - **Detección de rotura de secuencia:** Permite detectar si se alteró el `sequence_number` físico de un registro o su vínculo causal con el registro anterior (`previous_record_hash`).
  - **Detección de inserciones no autorizadas:** Permite detectar la inserción de registros intermedios o reordenamientos, ya que alterarían la relación unívoca entre registros contiguos.
  - **Detección de eliminaciones intermedias:** Permite detectar la eliminación de cualquier registro intermedio, dado que el registro subsiguiente apuntaría a un `previous_record_hash` inexistente o discordante.
  - **Verificación matemática de consistencia:** Permite que un auditor independiente verifique mediante recálculo determinista de hashes la consistencia secuencial de toda la bitácora desde el hash génesis.

- **Lo que NO garantiza por sí solo:**
  - **No impide la recomputación completa por un actor con acceso total al archivo:** Un usuario o atacante con control total del sistema operativo y del archivo de base de datos (`.db`), que cuente con las herramientas adecuadas, podría teóricamente recalcular todos los hashes de la cadena desde el punto modificado en adelante y reconstruir una cadena internamente consistente, a menos que existan mecanismos de anclaje externo independientes.
  - **No detecta la eliminación del último registro de la cadena:** Sin un punto de referencia externo (como un resumen periódico firmado, un timestamping RFC 3161 o un anclaje externo), la poda o eliminación del registro final no puede ser detectada únicamente a partir del archivo local si la cadena previa permanece intacta.
  - **No confiere autenticidad retroactiva:** El encadenamiento no valida ni certifica la veracidad de los hechos ocurridos antes de la migración ni la integridad de registros importados desde esquemas anteriores (001); únicamente certifica que lo importado no ha sido alterado desde el momento en que se generó la cadena 002.
  - **No sustituye los controles del sistema operativo:** La protección criptográfica dentro de la base de datos no reemplaza los controles de acceso del sistema operativo (permisos NTFS, listas de control de acceso, cifrado de disco BitLocker) ni los procedimientos de custodia física y operativa.
  - **La autenticidad reforzada requiere anclaje externo:** Para alcanzar valor probatorio forense definitivo, el sistema debe complementar el encadenamiento local con anclaje externo independiente (exportaciones selladas en PDF con checksums SHA-256, códigos QR en actas impresas, marcas de tiempo RFC 3161 o copias de seguridad en medios de almacenamiento inmutables WORM o externos de solo lectura).

- **Transparencia Forense:**
  - Los eventos importados se encadenan desde el hash génesis para dar continuidad a la secuencia, pero se etiquetan permanentemente como `event_origin = 'LEGACY_IMPORT'`. Los eventos nativos de TEMPERA 2.0 llevan `event_origin = 'SYSTEM_GENERATED_V2'`.

### 10.3. Límites de Seguridad en Entornos Windows Offline
> [!WARNING]
> **Modelo de Amenazas Real:**  
> TEMPERA es una aplicación de escritorio local que opera frecuentemente sin conectividad continua a internet. En consecuencia:
> 1. `%LOCALAPPDATA%` (o cualquier otra ruta en el perfil del usuario) **no constituye una barrera de seguridad infranqueable**: cualquier usuario con permisos de administrador en la máquina local o con acceso físico al almacenamiento puede leer, copiar y modificar archivos en esa ubicación.
> 2. La cadena criptográfica SHA-256 en `audit_trail` proporciona detección determinista de modificaciones locales no coordinadas o ediciones accidentales/maliciosas de registros intermedios, pero debe entenderse en el contexto de las limitaciones de persistencia local sin servidor centralizado.
> 3. Las defensas operativas recomendadas para mitigar este vector incluyen:
>    - Operar TEMPERA bajo cuentas de usuario estándar de Windows, restringiendo privilegios de administración.
>    - Habilitar cifrado de unidad completa (BitLocker) para salvaguardar los datos en reposo frente a accesos físicos no autorizados.
>    - Realizar exportaciones periódicas de actas de cierre y respaldos sellados con código QR y verificación externa de checksum a dispositivos de solo lectura o repositorios institucionales protegidos.

---

## 11. Calendario, Precedencia de Excepciones y Festivos Colombianos (Ley 51 de 1983)

### 11.1. Algoritmo Autónomo en Rust (Ley Emiliani)
El cálculo autónomo anual de festivos colombianos se ejecuta sin internet:
- **Pascua:** Algoritmo Gregoriano Anónimo de Meeus/Jones/Butcher. Festivos dependientes: Jueves Santo ($P-3$), Viernes Santo ($P-2$), Ascensión ($P+43$ trasladado al lunes), Corpus Christi ($P+64$ trasladado al lunes), Sagrado Corazón ($P+71$ trasladado al lunes).
- **Festivos Fijos Inamovibles:** 1 Ene, 1 May, 20 Jul, 7 Ago, 8 Dic, 25 Dic.
- **Festivos Trasladables al Siguiente Lunes (Ley 51 de 1983):** Reyes Magos (6 Ene), San José (19 Mar), San Pedro y San Pablo (29 Jun), Asunción (15 Ago), Día de la Raza (12 Oct), Todos los Santos (1 Nov), Independencia de Cartagena (11 Nov).

#### Tabla de Validación para el Año 2026:
| Fecha Original | Festivo | Fecha Oficial Aplicada (Ley 51/1983) |
|---|---|---|
| 06 de Enero (Martes) | Reyes Magos | **Lunes 12 de Enero de 2026** |
| 19 de Marzo (Jueves) | San José | **Lunes 23 de Marzo de 2026** |
| 05 de Abril (Domingo) | Domingo de Pascua | Base de cómputo Pascua 2026 |
| 02 de Abril / 03 de Abril | Jueves Santo / Viernes Santo | **02 y 03 de Abril de 2026** (Inamovibles) |
| 14 de Mayo (Jueves) | Ascensión ($P+43$) | **Lunes 18 de Mayo de 2026** |
| 04 de Junio (Jueves) | Corpus Christi ($P+64$) | **Lunes 08 de Junio de 2026** |
| 12 de Junio (Viernes) | Sagrado Corazón ($P+71$) | **Lunes 15 de Junio de 2026** |
| 29 de Junio (Lunes) | San Pedro y San Pablo | **Lunes 29 de Junio de 2026** |
| 15 de Agosto (Sábado) | Asunción de la Virgen | **Lunes 17 de Agosto de 2026** |
| 12 de Octubre (Lunes) | Día de la Raza | **Lunes 12 de Octubre de 2026** |
| 01 de Noviembre (Domingo)| Todos los Santos | **Lunes 02 de Noviembre de 2026** |
| 11 de Noviembre (Miérc.) | Indep. de Cartagena | **Lunes 16 de Noviembre de 2026** |

---

## 12. Procedimiento Seguro de Migración (12 Pasos Verificables)

La migración 001 $\rightarrow$ 002 se ejecutará bajo un protocolo estricto y verificable que impide cualquier pérdida de información o estado corrupto:

```
[Inicio de Migración]
       │
       ▼
1. Validar versión origen (schema_migrations version=1)
       │
       ▼
2. Copia de respaldo en caliente (SQLite Online Backup API)
       │
       ▼
3. Abrir copia en conexión aislada y validar (PRAGMA integrity_check = 'ok')
       │
       ▼
4. Ejecutar migración de prueba sobre copia temporal aislada
       │
       ▼
5. Comparar conteos exactos (COUNT(*) origen vs destino)
       │
       ▼
6. Validar integridad de muestras (IDs, valores térmicos crudos y finales)
       │
       ▼
7. Validar registros con soft-delete (COUNT(*) is_deleted == legacy_is_deleted)
       │
       ▼
8. Ejecutar PRAGMA integrity_check sobre base definitiva migrada
       │
       ▼
9. Ejecutar PRAGMA foreign_key_check sobre las 24 tablas
       │
       ▼
10. Validar compilación de índices y activación de triggers inmutables
       │
       ▼
11. Probar escenario de rollback simulado
       │
       ▼
12. Procedimiento de recuperación ante desastres validado
       │
       ▼
[Depuración de tablas 001 y COMMIT Definitivo]
```

### 12.1. Comportamiento ante Caída de Energía o Reinicio Durante la Migración
- Toda la migración estructural de datos se ejecuta en una **única transacción atómica** (`BEGIN IMMEDIATE TRANSACTION; ... COMMIT;`).
- Si Windows se reinicia, el proceso de TEMPERA finaliza forzosamente o se interrumpe la alimentación eléctrica en pleno proceso:
  - Gracias al motor WAL de SQLite, al reiniciar el computador el motor realiza un **rollback automático del archivo WAL**, restaurando el estado original de la base de datos de manera íntegra.
  - Como salvaguarda adicional, si el archivo de base de datos presentara corrupción física de sectores de disco, el mecanismo de arranque de TEMPERA detectará el fallo y restaurará automáticamente la base desde la copia de seguridad verificada en el Paso 2 (`pre_migration_001_snapshot.temperabak`).
  - **Las tablas antiguas de 001 (`thermometers`, `temperature_records`, etc.) no se eliminan físicamente sino hasta que los 12 pasos han sido completados y verificados con éxito**.

---

## 13. Configuraciones Predeterminadas Ratificadas

Se formalizan en la arquitectura las siguientes rutas predeterminadas de persistencia:

- **Directorio de Archivos Adjuntos:**  
  `%LOCALAPPDATA%\com.tempera.control\tempera\attachments\`  
  *(Almacena certificados de calibración, fotos de contingencia y actas PDF selladas).*
- **Directorio de Copias de Seguridad:**  
  `%LOCALAPPDATA%\com.tempera.control\tempera\backups\`  
  *(Almacena archivos empaquetados `.temperabak` generados por la aplicación).*
- **Flexibilidad de Configuración:**  
  Ambas rutas son configurables desde la interfaz de administración y pueden reubicarse en unidades de almacenamiento secundarias, discos externos o carpetas compartidas de red.
- **Aislamiento de la Carpeta de Instalación:**  
  Bajo ninguna circunstancia se almacenará la base de datos activa (`tempera.db`), sus archivos temporales (`tempera.db-wal`, `tempera.db-shm`) ni los adjuntos dentro del directorio de instalación de la aplicación (evitando fallos de permisos por UAC en `C:\Program Files`).

---

## 14. Matriz Final de Riesgos Residuales

| Riesgo Residual | Impacto | Probabilidad | Estrategia de Mitigación en el Diseño |
|---|---|---|---|
| **Alteración de fecha del BIOS/Windows por usuario Administrador** | Medio | Baja | TEMPERA valida en Rust la monotonía temporal: rechaza cualquier lectura cuyo timestamp sea inferior al timestamp del último registro asentado en la base de datos. |
| **Borrado físico de archivos en `%LOCALAPPDATA%`** | Alto | Baja | El catálogo `file_attachments` valida hashes SHA-256 en cada verificación; las copias de seguridad empaquetan tanto la base de datos como los adjuntos en contenedores sellados. |
| **Falla mecánica de disco durante checkpoint WAL** | Crítico | Muy baja | El guardián de persistencia ejecuta `PRAGMA wal_checkpoint(TRUNCATE)` con reintentos exponenciales y reporte estructurado antes de permitir el cierre del proceso. |

---

## 15. Dictamen Técnico Oficial

> ### **DICTAMEN TÉCNICO: APROBADO PARA IMPLEMENTACIÓN**
>
> **Fundamentación:**  
> La totalidad de las observaciones de integridad, metrología, dependencia circular, trazabilidad histórica y procedimiento seguro de migración han sido resueltas rigurosamente y documentadas sin ambigüedades. El modelo relacional de 24 tablas relacionales es plenamente consistente, implementable en SQLite 3 con claves foráneas activas y compatible con la arquitectura de Tauri 2 y Rust.
>
> **Estado de Implementación:**  
> En cumplimiento estricto de las directrices del **PROMPT 01H**, **NO se ha creado el archivo de migración `002_definitive_model.sql`, no se han ejecutado migraciones ni se ha modificado la base de datos activa**. El diseño se declara formalmente **aprobado y cerrado**, quedando a la espera de la instrucción formal para iniciar la implementación de la migración 002.

---

## 16. Anexo de Reconciliación de Inventario — Subsistema de Seguridad y Autenticación (Migración 003)

### 16.1. Inventario Físico Reconciliado de Tablas Relacionales

Tras la aplicación de las migraciones 001, 002 y 003, el catálogo físico de SQLite (`sqlite_master`) alberga un total de **35 tablas relacionales**, categorizadas rigurosamente en dos grupos:

1. **Tablas Físicas Activas de TEMPERA 2.0 (28 Tablas):**
   - **Tablas 1 a 24:** Definidas en la Migración 002 (`002_definitive_model.sql`):
     - *Topología:* `facilities`, `areas`
     - *Activos:* `equipment`, `equipment_location_history`
     - *Metrología:* `measurement_points`, `temperature_ranges`, `calibration_records`
     - *Planificación:* `schedule_templates`, `calendar_exceptions`, `scheduled_obligations`
     - *Operación:* `measurement_readings`, `measurement_corrections`, `omission_justifications`
     - *Calidad:* `incidents`, `corrective_actions`
     - *Cierres:* `monthly_closure_periods`, `monthly_closure_versions`, `closure_reopenings`
     - *Seguridad e Infraestructura:* `users`, `user_area_scopes`, `audit_trail`, `file_attachments`, `backup_records`, `restoration_records`
   - **Tablas 25 a 28:** Incorporadas en la Migración 003 (`003_auth_security_subsystem.sql`):
     - **25. `system_configuration`:** Parámetros institucionales del sistema y marcador permanente irreversible de bootstrap (`system_bootstrap_completed`).
     - **26. `historical_unresolved_accounts`:** Cuarentena y aislamiento administrativo preventivo de cuentas de usuario con roles anómalos, nulos, vacíos o desconocidos.
     - **27. `user_sessions`:** Sesiones persistentes de usuario autenticado, identificadas por hash criptográfico SHA-256 de token opaco de 32 bytes con control estricto de timeout por inactividad y timeout absoluto.
     - **28. `user_role_history_log`:** Bitácora inmutable de homologación determinista y trazabilidad histórica literal de roles de usuario.

2. **Tablas Históricas Legadas de Versión 001 (7 Tablas en Solo Lectura):**
   - Preservadas para fines forenses, de auditoría retrospectiva y no repudio:
     `thermometers`, `temperature_records`, `measurement_schedules`, `monthly_closures`, `legacy_incidents` (renombrada desde `incidents`), `backup_history`, `audit_logs`.
   - Estas tablas se encuentran selladas mediante triggers que impiden operaciones de inserción, actualización o eliminación (`INSERT`, `UPDATE`, `DELETE`).

### 16.2. Vistas Forenses y de Consulta
- **De Migración 002:**
  - `v_active_equipment`: Equipos operativos con su área y sede.
  - `v_thermometer_full_details`: Detalle metrológico de puntos de medición.
  - `v_pending_obligations`: Obligaciones pendientes de toma.
  - `v_historical_temperature_records`: Historial unificado de lecturas.
- **De Migración 003:**
  - `v_session_history`: Vista forense de auditoría de sesiones que relaciona `user_sessions` con datos de perfil de `users` (`username`, `full_name`, `role`, tokens revocados y razones de cierre).

### 16.3. Matriz de Claves Foráneas del Subsistema de Seguridad (Migración 003)

Todas las claves foráneas de las nuevas tablas siguen estrictamente la política `ON DELETE RESTRICT`, garantizando que ningún registro histórico o forense pueda ser borrado en cascada ni quedar huérfano:

| Tabla Origen | Columna FK | Tabla Destino | Regla ON DELETE | Regla ON UPDATE | Justificación Técnica |
|---|---|---|---|---|---|
| `system_configuration` | *(Ninguna)* | *(Ninguna)* | N/A | N/A | Tabla autónoma de configuración local protegida por triggers de bloqueo. |
| `historical_unresolved_accounts` | `user_id` | `users(id)` | **RESTRICT** | NO ACTION | Impide eliminar usuarios puestos en cuarentena administrativa. |
| `historical_unresolved_accounts` | `resolved_by_user_id` | `users(id)` | **RESTRICT** | NO ACTION | Preserva la identidad del administrador o superadmin que resolvió la cuarentena. |
| `user_sessions` | `user_id` | `users(id)` | **RESTRICT** | NO ACTION | Prohíbe borrar usuarios con sesiones asociadas (activas o históricas). |
| `user_role_history_log` | `user_id` | `users(id)` | **RESTRICT** | NO ACTION | Mantiene intacta la referencia histórica forense de transformaciones de roles. |

### 16.4. Semántica de Desactivación Lógica vs. Borrado Físico
- En TEMPERA, los usuarios **nunca se eliminan físicamente** de la base de datos de producción (`DELETE FROM users`).
- La desactivación se realiza de manera segura mediante **baja lógica** (`UPDATE users SET is_active = 0 WHERE id = ?`).
- Esta operación no entra en conflicto con las restricciones `ON DELETE RESTRICT` de SQLite, ya que `RESTRICT` solo se dispara ante sentencias `DELETE`.
- En consecuencia, archivar una cuenta desactiva su capacidad de iniciar sesión, pero preserva al 100% sus sesiones históricas (`user_sessions`), su bitácora de roles (`user_role_history_log`), sus registros de cuarentena (`historical_unresolved_accounts`) y su trazabilidad en la cadena SHA-256 (`audit_trail`).

### 16.5. Triggers de Seguridad e Inmutabilidad de la Migración 003
Para brindar garantías de seguridad a nivel de motor SQLite que no dependan del software aplicativo, se implementan los siguientes 4 triggers:

1. **`trg_protect_locked_system_configuration`:**
   - Evento: `BEFORE UPDATE ON system_configuration FOR EACH ROW WHEN OLD.is_locked = 1`
   - Acción: `SELECT RAISE(ABORT, 'ERR_CONFIG_LOCKED: Locked system configuration keys cannot be modified or reset.');`
   - Función: Impide alterar valores bloqueados, protegiendo de forma irreversible el marcador `system_bootstrap_completed`.

2. **`trg_prevent_delete_locked_system_configuration`:**
   - Evento: `BEFORE DELETE ON system_configuration FOR EACH ROW WHEN OLD.is_locked = 1`
   - Acción: `SELECT RAISE(ABORT, 'ERR_CONFIG_LOCKED: Locked system configuration keys cannot be deleted.');`
   - Función: Impide eliminar registros de configuración con `is_locked = 1`.

3. **`trg_prevent_update_user_role_history_log`:**
   - Evento: `BEFORE UPDATE ON user_role_history_log`
   - Acción: `SELECT RAISE(ABORT, 'ERR_ROLE_HISTORY_IMMUTABLE: user_role_history_log records are permanently immutable.');`
   - Función: Rechaza incondicionalmente cualquier intento de modificar `original_role_value`, `canonical_role_assigned` o `transformation_status`.

4. **`trg_prevent_delete_user_role_history_log`:**
   - Evento: `BEFORE DELETE ON user_role_history_log`
   - Acción: `SELECT RAISE(ABORT, 'ERR_ROLE_HISTORY_IMMUTABLE: Deletion of user_role_history_log records is strictly forbidden.');`
   - Función: Rechaza incondicionalmente cualquier intento de borrar registros de la bitácora histórica de roles.

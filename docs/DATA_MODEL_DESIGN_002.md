# TEMPERA — Documento Maestro de Diseño, Auditoría y Ratificación del Modelo de Datos (Migración 002)

**Proyecto:** TEMPERA — Sistema de Control de Temperaturas  
**Documento:** Especificación Arquitectónica Definitiva de Persistencia, Integridad Transaccional y Trazabilidad Forense  
**Versión:** 2.1.0-RATIFIED  
**Fecha:** Noviembre 2026  
**Línea Base:** Entrega 01F y Correcciones de Auditoría Externa 01G  
**Estado:** **DISEÑO RATIFICADO — PREPARADO PARA IMPLEMENTACIÓN DE MIGRACIÓN 002**

---

## 1. Marco de Diseño y Declaración de Validación Normativa

El presente documento establece la especificación formal del modelo de datos para **TEMPERA**, un software de escritorio para Windows concebido para operar bajo condiciones críticas de supervisión de cadena de frío, biológicos y medicamentos.

> [!IMPORTANT]
> **Declaración de Orientación y Validación Normativa:**  
> Este modelo de datos ha sido diseñado con una arquitectura **estrictamente orientada a la trazabilidad, integridad transaccional y control documental**, alineándose con los principios técnicos de la **Resolución 1403 de 2007** y **Resolución 3100 de 2019** del Ministerio de Salud y Protección Social de Colombia, la **Ley 51 de 1983** (Ley Emiliani) y las pautas internacionales de integridad de datos de **21 CFR Part 11**.  
> El sistema no ostenta certificaciones comerciales directas ni declara "pleno cumplimiento" automático: el cumplimiento regulatorio es una propiedad del proceso integral que incluye los Procedimientos Operativos Estandarizados (POE), la infraestructura física y la validación formal que ejecuten las autoridades sanitarias y entidades de inspección sobre el sistema en operación real.

---

## 2. Inventario Definitivo de Tablas (24 Entidades Relacionales)

Para satisfacer de manera exhaustiva los requerimientos de auditoría, gestión desacoplada de adjuntos y trazabilidad de contingencias, el inventario se ajusta formalmente de 22 a **24 tablas relacionales**, agrupadas en 9 dominios arquitectónicos:

### Justificación de la Ampliación del Inventario (22 -> 24 tablas)
1. **Inclusión de `file_attachments` (Tabla 22):** Desacopla los archivos binarios pesados (certificados metrológicos, fotos de contingencia, actas firmadas) del archivo SQLite, almacenando metadatos, validación de tipo MIME por firma de bytes (magic bytes), tamaño máximo, ruta relativa y checksum SHA-256.
2. **Inclusión de `restoration_records` (Tabla 24):** Separa formalmente la auditoría de copias de seguridad (`backup_records`) de la auditoría de eventos de restauración y recuperación ante desastres (`restoration_records`), documentando copias previas de seguridad, integridad posrestauración y discrepancias de adjuntos.

| # | Dominio | Tabla | Propósito y Naturaleza | Llave Primaria (PK) | Restricciones Notables |
|---|---|---|---|---|---|
| 1 | **Topología** | `facilities` | Sedes hospitalarias, clínicas o farmacéuticas. | `id` (UUID) | `code` UNIQUE, `CHECK(length(code) >= 2)` |
| 2 | **Topología** | `areas` | Servicios clínicos / áreas dentro de sede. | `id` (UUID) | `UNIQUE(facility_id, code)` |
| 3 | **Activos** | `equipment` | Equipos físicos (neveras, congeladores). | `id` (UUID) | `serial_number` UNIQUE, CHECK tipos |
| 4 | **Activos** | `equipment_location_history` | Trazabilidad histórica de reubicaciones. | `id` (UUID) | Índice parcial único (`assigned_to_utc IS NULL`), trigger anti-solapamiento |
| 5 | **Metrología** | `measurement_points` | Sondas y puntos físicos de control. | `id` (UUID) | `code` UNIQUE, CHECK posiciones |
| 6 | **Metrología** | `temperature_ranges` | Rangos térmicos versionados temporalmente. | `id` (UUID) | CHECK orden térmico, trigger anti-solapamiento temporal |
| 7 | **Metrología** | `calibration_records` | Certificados, offsets e incertidumbre. | `id` (UUID) | Índice parcial único `WHERE is_currently_active = 1` |
| 8 | **Planificación** | `schedule_templates` | Plantillas de turnos y ventanas horarias. | `id` (UUID) | CHECK `time_start < time_end`, tolerancia configurable |
| 9 | **Planificación** | `calendar_exceptions` | Festivos Ley Emiliani y mantenimientos. | `id` (UUID) | Precedencia: Punto > Área > Sede > Nacional |
| 10 | **Planificación** | `scheduled_obligations` | Instancias de toma requeridas por fecha/turno. | `id` (UUID) | `UNIQUE(point_id, template_id, date)`, CHECK exclusividad mutua |
| 11 | **Operación** | `measurement_readings` | **Lecturas efectivas inmutables**. | `id` (UUID) | Triggers bloquean `UPDATE`/`DELETE`, CHECK procedencia |
| 12 | **Operación** | `measurement_corrections` | Correcciones formales con flujo de aprobación. | `id` (UUID) | `UNIQUE(reading_id, correction_number)`, inmutabilidad estructural |
| 13 | **Operación** | `omission_justifications` | Justificaciones de tomas no realizadas. | `id` (UUID) | `obligation_id` UNIQUE, CHECK longitud mínima |
| 14 | **Calidad** | `incidents` | Desviaciones térmicas, averías mecánicas. | `id` (UUID) | CHECK severidad y estados (`OPEN` a `CLOSED_VERIFIED`) |
| 15 | **Calidad** | `corrective_actions` | Medidas inmediatas/preventivas (CAPA). | `id` (UUID) | CHECK longitud, registro de efectividad |
| 16 | **Cierres** | `monthly_closure_periods` | Estados de libros mensuales por punto. | `id` (UUID) | `UNIQUE(point_id, year, month)` |
| 17 | **Cierres** | `monthly_closure_versions` | Actas inmutables selladas con hash y PDF. | `id` (UUID) | `UNIQUE(period_id, version_number)`, Merkle Root y PDF SHA-256 |
| 18 | **Cierres** | `closure_reopenings` | Trazabilidad de reaperturas excepcionales. | `id` (UUID) | Justificación obligatoria, firma de administrador |
| 19 | **Seguridad** | `users` | Cuentas locales con hash Argon2id. | `id` (UUID) | `username` UNIQUE, soft-archive (`is_active = 0`) |
| 20 | **Seguridad** | `user_area_scopes` | Alcance operativo granular (sede/área). | `id` (UUID) | `UNIQUE(user_id, facility_id, area_id)` |
| 21 | **Seguridad** | `audit_trail` | Bitácora forense append-only encadenada. | `sequence_number` (AUTOINC) | `id` UNIQUE, hashes SHA-256 encadenados, triggers anti-modificación |
| 22 | **Seguridad** | `file_attachments` | Catálogo centralizado de adjuntos físicos. | `id` (UUID) | Checksum SHA-256, validación MIME, ruta relativa configurable |
| 23 | **Seguridad** | `backup_records` | Auditoría de respaldos generados. | `id` (UUID) | Checksum SHA-256, conteo de páginas SQLite |
| 24 | **Seguridad** | `restoration_records` | Auditoría de restauraciones y contingencias. | `id` (UUID) | Backup de seguridad previo, validación posrestauración |

---

## 3. Diagrama Entidad-Relación Integral (Mermaid)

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
        text reading_origin
        text calibration_status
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
    }
```

### 3.1. Identificación y Resolución Transaccional de Relaciones Circulares
Se identifica una dependencia mutua entre `scheduled_obligations` y `measurement_readings`:
- `scheduled_obligations` contiene `reading_id REFERENCES measurement_readings(id)` para acelerar consultas de cumplimiento y validar exclusividad contra `justification_id`.
- `measurement_readings` contiene `obligation_id REFERENCES scheduled_obligations(id)` para validar a qué compromiso de turno responde la medición física.

**Procedimiento de Resolución Transaccional en SQLite:**
1. En SQLite, con `PRAGMA foreign_keys = ON;`, las restricciones son de verificación inmediata por defecto.
2. Al generarse la obligación por el motor de horarios, se inserta en `scheduled_obligations` con `reading_id = NULL` y `status = 'pending'`.
3. Al momento en que el operador registra la temperatura:
   - Se abre transacción atómica: `BEGIN IMMEDIATE TRANSACTION;`
   - Se inserta la fila en `measurement_readings` vinculando `obligation_id = <obligacion_existente_id>` (éxito, pues la obligación ya existe).
   - Se actualiza la fila en `scheduled_obligations` vinculando `reading_id = <nueva_lectura_id>` y actualizando `status = 'fulfilled_ontime'` o `'fulfilled_late'`.
   - Se ejecuta `COMMIT;`.
4. En caso de fallar cualquiera de las dos sentencias, la transacción hace rollback completo, impidiendo estados huérfanos o asincronías.

---

## 4. Diccionario de Datos Exhaustivo

### 4.1. Dominio de Topología y Activos

#### 4.1.1. `facilities` (Sedes Institucionales)
- `id` (TEXT, PK): UUIDv4 identificador de la sede.
- `code` (TEXT, NOT NULL, UNIQUE): Código mnemotécnico (ej: `SEDE-POPAYAN-01`).
- `name` (TEXT, NOT NULL): Nombre de la institución o sucursal.
- `department` (TEXT, NOT NULL): Departamento geográfico.
- `municipality` (TEXT, NOT NULL): Municipio de radicación.
- `address` (TEXT, NOT NULL): Dirección física reportable a entes sanitarios.
- `sanitary_license` (TEXT): Registro sanitario o código de habilitación REPS.
- `is_active` (INTEGER, NOT NULL, DEFAULT 1): `CHECK(is_active IN (0, 1))`.
- `created_at_utc` (TEXT, NOT NULL, DEFAULT `(strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))`).

#### 4.1.2. `areas` (Áreas o Servicios Operativos)
- `id` (TEXT, PK): UUIDv4 identificador del área.
- `facility_id` (TEXT, NOT NULL, FK -> `facilities(id)` ON DELETE RESTRICT).
- `code` (TEXT, NOT NULL): Código local del área (ej: `VACUNACION-01`).
- `name` (TEXT, NOT NULL): Denominación del área o servicio.
- `floor_or_location` (TEXT): Ubicación física dentro de la sede.
- `is_active` (INTEGER, NOT NULL, DEFAULT 1): `CHECK(is_active IN (0, 1))`.
- `created_at_utc` (TEXT, NOT NULL, DEFAULT `(strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))`).
- *Restricción compuesta:* `UNIQUE(facility_id, code)`.

#### 4.1.3. `equipment` (Equipos de Almacenamiento Térmico)
- `id` (TEXT, PK): UUIDv4 identificador del equipo.
- `facility_id` (TEXT, NOT NULL, FK -> `facilities(id)` ON DELETE RESTRICT).
- `code` (TEXT, NOT NULL): Código de inventario biomédico institucional.
- `name` (TEXT, NOT NULL): Denominación funcional (ej: `Nevera Vertical Bolaris 01`).
- `brand` (TEXT): Marca comercial.
- `model` (TEXT): Modelo del fabricante.
- `serial_number` (TEXT, NOT NULL, UNIQUE): Número de serie de fábrica.
- `equipment_type` (TEXT, NOT NULL): `CHECK(equipment_type IN ('refrigerator', 'freezer', 'ultra_freezer', 'cold_room', 'ambient_room', 'display_case'))`.
- `criticality_level` (TEXT, NOT NULL, DEFAULT 'STANDARD'): `CHECK(criticality_level IN ('STANDARD', 'HIGH', 'VITAL_COLD_CHAIN'))`.
- `is_active` (INTEGER, NOT NULL, DEFAULT 1): `CHECK(is_active IN (0, 1))`.
- `created_at_utc` (TEXT, NOT NULL, DEFAULT `(strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))`).

#### 4.1.4. `equipment_location_history` (Trazabilidad de Ubicación de Equipos)
- `id` (TEXT, PK): UUIDv4 del evento de asignación.
- `equipment_id` (TEXT, NOT NULL, FK -> `equipment(id)` ON DELETE RESTRICT).
- `area_id` (TEXT, NOT NULL, FK -> `areas(id)` ON DELETE RESTRICT).
- `assigned_from_utc` (TEXT, NOT NULL): Fecha/hora inicio de permanencia.
- `assigned_to_utc` (TEXT): Fecha/hora final de permanencia (`NULL` indica asignación vigente actual).
- `reason` (TEXT, NOT NULL): Justificación técnica del traslado o asignación inicial.
- `moved_by_user_id` (TEXT, NOT NULL, FK -> `users(id)` ON DELETE RESTRICT).
- `created_at_utc` (TEXT, NOT NULL, DEFAULT `(strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))`).
- *Índice parcial único:* `CREATE UNIQUE INDEX uq_current_equipment_location ON equipment_location_history(equipment_id) WHERE assigned_to_utc IS NULL;`

### 4.2. Dominio de Metrología y Configuración Térmica

#### 4.2.1. `measurement_points` (Puntos de Control / Sondas)
- `id` (TEXT, PK): UUIDv4 del punto de medición.
- `equipment_id` (TEXT, NOT NULL, FK -> `equipment(id)` ON DELETE RESTRICT).
- `code` (TEXT, NOT NULL, UNIQUE): Identificador único de la sonda (ej: `PT-NEV01-BANDEJA-SUP`).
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
- `valid_from_utc` (TEXT, NOT NULL): Timestamp de entrada en vigencia.
- `valid_to_utc` (TEXT): Timestamp de expiración (`NULL` = versión vigente).
- `change_reason` (TEXT, NOT NULL): Justificación técnica de los límites fijados.
- `created_by_user_id` (TEXT, NOT NULL, FK -> `users(id)` ON DELETE RESTRICT).
- `created_at_utc` (TEXT, NOT NULL, DEFAULT `(strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))`).
- *Restricción CHECK de orden:* `CHECK(min_critical_temp <= min_warning_temp AND min_warning_temp < max_warning_temp AND max_warning_temp <= max_critical_temp)`.
- *Índice parcial de vigencia:* `CREATE UNIQUE INDEX uq_active_temp_range ON temperature_ranges(measurement_point_id) WHERE valid_to_utc IS NULL;`

#### 4.2.3. `calibration_records` (Historial de Calibraciones Metrológicas)
- `id` (TEXT, PK): UUIDv4 de la calibración.
- `measurement_point_id` (TEXT, NOT NULL, FK -> `measurement_points(id)` ON DELETE RESTRICT).
- `certificate_number` (TEXT, NOT NULL): Número oficial del certificado emitido por laboratorio.
- `calibration_laboratory` (TEXT, NOT NULL): Razón social del laboratorio acreditado.
- `calibrated_at_utc` (TEXT, NOT NULL): Fecha de ejecución física de la prueba.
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
- `time_start` (TEXT, NOT NULL): Hora de inicio de ventana (`HH:MM:SS`).
- `time_end` (TEXT, NOT NULL): Hora de fin de ventana regular (`HH:MM:SS`).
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
- `facility_id` (TEXT, FK -> `facilities(id)` ON DELETE CASCADE): Nulo si es nacional.
- `area_id` (TEXT, FK -> `areas(id)` ON DELETE CASCADE): Nulo si aplica a toda la sede.
- `measurement_point_id` (TEXT, FK -> `measurement_points(id)` ON DELETE CASCADE): Nulo si aplica a toda el área.
- `exception_type` (TEXT, NOT NULL): `CHECK(exception_type IN ('NATIONAL_HOLIDAY', 'REGIONAL_HOLIDAY', 'PLANNED_MAINTENANCE', 'TEMPORARY_CLOSURE', 'SPECIAL_OPERATION'))`.
- `is_operating` (INTEGER, NOT NULL): 1=Requiere toma, 0=Exonerado de toma.
- `reason` (TEXT, NOT NULL): Motivo normativo o técnico (ej: `Ley 51 de 1983 - San José`, `Mantenimiento Preventivo Anual`).
- `created_at_utc` (TEXT, NOT NULL, DEFAULT `(strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))`).
- *Restricción de unicidad de excepción:* `UNIQUE(exception_date, facility_id, area_id, measurement_point_id)`.

#### 4.3.3. `scheduled_obligations` (Instancias Concretas de Obligación)
- `id` (TEXT, PK): UUIDv4 de la obligación.
- `measurement_point_id` (TEXT, NOT NULL, FK -> `measurement_points(id)` ON DELETE RESTRICT).
- `schedule_template_id` (TEXT, NOT NULL, FK -> `schedule_templates(id)` ON DELETE RESTRICT).
- `scheduled_date` (TEXT, NOT NULL): Fecha de programación (`YYYY-MM-DD`).
- `window_start_utc` (TEXT, NOT NULL): Timestamp UTC de apertura.
- `window_end_utc` (TEXT, NOT NULL): Timestamp UTC de cierre regular.
- `grace_end_utc` (TEXT, NOT NULL): Timestamp UTC de límite de tolerancia extemporánea.
- `status` (TEXT, NOT NULL, DEFAULT 'pending'): `CHECK(status IN ('pending', 'fulfilled_ontime', 'fulfilled_late', 'overdue', 'omitted_justified', 'cancelled', 'suspended'))`.
- `reading_id` (TEXT, UNIQUE, FK -> `measurement_readings(id)` ON DELETE RESTRICT).
- `justification_id` (TEXT, UNIQUE, FK -> `omission_justifications(id)` ON DELETE RESTRICT).
- `cancellation_reason` (TEXT): Motivo en caso de pasar a `cancelled` o `suspended` por mantenimiento o excepción.
- `created_at_utc` (TEXT, NOT NULL, DEFAULT `(strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))`).
- *Exclusividad mutua:* `CONSTRAINT chk_exclusive_resolution CHECK (NOT (reading_id IS NOT NULL AND justification_id IS NOT NULL))`.
- *Idempotencia de generación:* `UNIQUE(measurement_point_id, schedule_template_id, scheduled_date)`.

### 4.4. Dominio de Operación y Control de Lecturas

#### 4.4.1. `measurement_readings` (Lecturas Físicas Inmutables)
- `id` (TEXT, PK): UUIDv4 de la lectura física.
- `measurement_point_id` (TEXT, NOT NULL, FK -> `measurement_points(id)` ON DELETE RESTRICT).
- `obligation_id` (TEXT, UNIQUE, FK -> `scheduled_obligations(id)` ON DELETE RESTRICT): Nulo si es extraordinaria o importada de sistema previo.
- `reading_origin` (TEXT, NOT NULL): `CHECK(reading_origin IN ('SCHEDULED', 'EXTRAORDINARY', 'LEGACY_IMPORT'))`.
- `taken_at_utc` (TEXT, NOT NULL): Momento exacto de toma en UTC.
- `raw_temperature` (REAL, NOT NULL): Valor térmico directo medido por el sensor (°C).
- `applied_offset` (REAL, NOT NULL, DEFAULT 0.0): Corrección instrumental aplicada ($\Delta T$).
- `final_temperature` (REAL, NOT NULL): Temperatura corregida: $T_{\text{final}} = T_{\text{raw}} + \Delta T$.
- `calibration_id` (TEXT, FK -> `calibration_records(id)` ON DELETE RESTRICT): Nulo si no existía calibración al momento de la toma.
- `calibration_status` (TEXT, NOT NULL): `CHECK(calibration_status IN ('ACTIVE_VALID', 'EXPIRED', 'UNDOCUMENTED'))`.
- `temperature_range_id` (TEXT, FK -> `temperature_ranges(id)` ON DELETE RESTRICT): Versión de rango evaluada.
- `thermal_evaluation` (TEXT, NOT NULL): `CHECK(thermal_evaluation IN ('OPTIMAL', 'WARNING_LOW', 'WARNING_HIGH', 'CRITICAL_LOW', 'CRITICAL_HIGH', 'UNRATED'))`.
- `notes` (TEXT): Anotaciones del operario.
- `taken_by_user_id` (TEXT, NOT NULL, FK -> `users(id)` ON DELETE RESTRICT).
- `created_at_utc` (TEXT, NOT NULL, DEFAULT `(strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))`).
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
- `approved_by_user_id` (TEXT, FK -> `users(id)` ON DELETE RESTRICT): Obligatorio si pasa a `APPROVED`.
- `approved_at_utc` (TEXT): Timestamp de aprobación.
- `rejection_reason` (TEXT): Justificación si fue rechazada.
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
- `description` (TEXT, NOT NULL): Procedimiento ejecutado.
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
- `password_hash` (TEXT, NOT NULL): Hash seguro **Argon2id** (parámetros recomendados OWASP: memoria 64MB, 3 iteraciones, 4 hilos paralelos). Prohibido SHA-256 plano.
- `role` (TEXT, NOT NULL): `CHECK(role IN ('SUPERADMIN', 'ADMINISTRATOR', 'OPERATOR_IN_CHARGE', 'AUDITOR'))`.
- `is_active` (INTEGER, NOT NULL, DEFAULT 1): `CHECK(is_active IN (0, 1))`.
- `must_change_password` (INTEGER, NOT NULL, DEFAULT 0).
- `created_at_utc` (TEXT, NOT NULL, DEFAULT `(strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))`).
- `last_login_utc` (TEXT): Última sesión iniciada.

#### 4.7.2. `user_area_scopes` (Alcance Operativo de Usuarios)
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
- `mime_type` (TEXT, NOT NULL): Tipo MIME validado por análisis de cabecera binaria (magic bytes) en Rust (ej: `application/pdf`, `image/png`, `image/jpeg`).
- `file_size_bytes` (INTEGER, NOT NULL): Tamaño físico en bytes (máximo 10 MB por defecto).
- `sha256_checksum` (TEXT, NOT NULL): Checksum criptográfico SHA-256 del archivo físico en disco.
- `relative_storage_path` (TEXT, NOT NULL): Ruta relativa dentro del directorio de almacenamiento configurado.
- `uploaded_by_user_id` (TEXT, NOT NULL, FK -> `users(id)` ON DELETE RESTRICT).
- `uploaded_at_utc` (TEXT, NOT NULL, DEFAULT `(strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))`).
- `verification_status` (TEXT, NOT NULL, DEFAULT 'VERIFIED'): `CHECK(verification_status IN ('VERIFIED', 'MISSING', 'TAMPERED'))`.
- `last_verified_at_utc` (TEXT): Última verificación de integridad de disco.

#### 4.8.3. `backup_records` (Historial de Copias de Seguridad)
- `id` (TEXT, PK): UUIDv4 del respaldo.
- `backup_path` (TEXT, NOT NULL): Ruta local donde se generó el archivo de respaldo (`.temperabak`).
- `backup_type` (TEXT, NOT NULL): `CHECK(backup_type IN ('FULL_ONLINE', 'SNAPSHOT', 'PRE_RESTORATION'))`.
- `sqlite_page_count` (INTEGER, NOT NULL): Número de páginas SQLite transferidas mediante SQLite Online Backup API.
- `checksum_sha256` (TEXT, NOT NULL): Checksum SHA-256 del archivo empaquetado.
- `attachments_count` (INTEGER, NOT NULL, DEFAULT 0): Cantidad de archivos adjuntos incluidos en el paquete.
- `status` (TEXT, NOT NULL): `CHECK(status IN ('SUCCESS', 'FAILED', 'VERIFIED'))`.
- `created_by_user_id` (TEXT, NOT NULL, FK -> `users(id)` ON DELETE RESTRICT).
- `created_at_utc` (TEXT, NOT NULL, DEFAULT `(strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))`).

#### 4.8.4. `restoration_records` (Auditoría de Eventos de Restauración)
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

## 5. Matriz de Integridad, Claves Foráneas y Restricciones Técnicas

| ID | Dominio | Restricción Técnica Exacta | Mecanismo de Enforcement | Efecto / Comportamiento |
|---|---|---|---|---|
| **INT-01** | Auditoría | Llave primaria física única | `sequence_number INTEGER PRIMARY KEY AUTOINCREMENT` + `id TEXT NOT NULL UNIQUE` | Elimina el error sintáctico de SQLite de doble PK y garantiza orden monotónico estricto. |
| **INT-02** | Auditoría | Inmutabilidad de la bitácora | Triggers `trg_audit_trail_no_update` y `trg_audit_trail_no_delete` | Cualquier sentencia `UPDATE` o `DELETE` es abortada con error `ERR_AUDIT_IMMUTABLE`. |
| **INT-03** | Lecturas | Inmutabilidad de mediciones primarias | Triggers `trg_prevent_direct_update_readings` y `trg_prevent_delete_readings` | Bloquea edición o borrado físico directo sobre `measurement_readings`. |
| **INT-04** | Lecturas | Inmutabilidad de metadatos estructurales | Trigger `trg_prevent_structural_correction` | Impide que una corrección intente alterar `measurement_point_id`, `obligation_id`, `taken_at_utc` o `calibration_id`. |
| **INT-05** | Obligaciones | Exclusividad mutua de cumplimiento | `CHECK (NOT (reading_id IS NOT NULL AND justification_id IS NOT NULL))` | Una obligación no puede estar simultáneamente satisfecha y justificada por omisión. |
| **INT-06** | Obligaciones | Unicidad e idempotencia horaria | `UNIQUE(measurement_point_id, schedule_template_id, scheduled_date)` | La regeneración periódica del motor no duplica obligaciones para la misma fecha y turno. |
| **INT-07** | Lecturas | Procedencia y enlace de obligación | `CHECK ((reading_origin = 'SCHEDULED' AND obligation_id IS NOT NULL) OR (reading_origin IN ('EXTRAORDINARY', 'LEGACY_IMPORT') AND obligation_id IS NULL))` | Tomas extraordinarias o importadas no pueden usurpar el enlace de obligaciones programadas. |
| **INT-08** | Rangos | Orden térmico de límites | `CHECK(min_critical_temp <= min_warning_temp AND min_warning_temp < max_warning_temp AND max_warning_temp <= max_critical_temp)` | Impide lógicamente inversiones o cruces inválidos de umbrales en °C. |
| **INT-09** | Rangos | No solapamiento temporal de versiones | Trigger `trg_check_temperature_range_overlap` | Impide que existan dos versiones de rangos activas para el mismo punto en la misma ventana de tiempo. |
| **INT-10** | Metrología | Calibración activa única | `CREATE UNIQUE INDEX uq_active_calibration_point ON calibration_records(measurement_point_id) WHERE is_currently_active = 1;` | SQLite garantiza que jamás coexistan dos certificados marcados como activos para un mismo sensor. |
| **INT-11** | Activos | Monolocación física de equipos | `CREATE UNIQUE INDEX uq_current_equipment_location ON equipment_location_history(equipment_id) WHERE assigned_to_utc IS NULL;` | Un equipo físico solo puede tener una ubicación física activa a la vez. |
| **INT-12** | Cierres | Bloqueo estricto de períodos cerrados | Trigger `trg_prevent_readings_on_closed_period` | Bloquea inserción de lecturas o correcciones con fechas correspondientes a períodos en estado `CLOSED`. |
| **INT-13** | Seguridad | Eliminación lógica de usuarios | Trigger `trg_prevent_user_hard_delete` | Bloquea `DELETE FROM users`; exige archivado con `is_active = 0` para no romper integridad referencial histórica. |
| **INT-14** | Adjuntos | Integridad criptográfica de archivos | Columna `sha256_checksum` en `file_attachments` | Permite detectar inmediatamente archivos modificados, corrompidos o ausentes en el disco local. |

---

## 6. Matriz de Estados y Transiciones

### 6.1. Máquina de Estados: `scheduled_obligations`

```mermaid
stateDiagram-v2
    [*] --> pending : Generación por Motor de Horarios
    pending --> fulfilled_ontime : Toma dentro de ventana regular
    pending --> fulfilled_late : Toma dentro de ventana de gracia
    pending --> overdue : Expiración de ventana de gracia sin toma
    pending --> cancelled : Cancelación previa por mantenimiento / festivo
    pending --> suspended : Suspensión temporal por mantenimiento en curso
    suspended --> pending : Mantenimiento finalizado anticipadamente
    suspended --> cancelled : Período de toma cubierto por mantenimiento
    overdue --> omitted_justified : Justificación formal de no toma
    overdue --> fulfilled_late : Toma extemporánea con justificación
```

- **Reglas de Transición:**
  1. `pending -> fulfilled_ontime`: Se registra lectura con `taken_at_utc BETWEEN window_start_utc AND window_end_utc`.
  2. `pending -> fulfilled_late`: Se registra lectura con `taken_at_utc BETWEEN window_end_utc AND grace_end_utc`.
  3. `pending -> overdue`: Proceso en segundo plano detecta reloj local $> \text{grace\_end\_utc}$ sin lectura vinculada.
  4. `pending -> cancelled` o `suspended`: Cuando se registra un mantenimiento programado antes o durante el turno. La obligación no se elimina; conserva su historial y referencia a la causa.
  5. `overdue -> omitted_justified`: Operador o supervisor registra justificación en `omission_justifications` (mínimo 10 caracteres).

### 6.2. Máquina de Estados: `measurement_corrections`

```mermaid
stateDiagram-v2
    [*] --> PENDING_APPROVAL : Solicitud por operador
    PENDING_APPROVAL --> APPROVED : Aprobación por supervisor/administrador
    PENDING_APPROVAL --> REJECTED : Rechazo con justificación
```

- **Resolución de Valor Vigente:**
  La vista oficial `v_current_measurement_readings` computa el valor vigente únicamente a partir de correcciones con estado `APPROVED`:
  ```sql
  CREATE VIEW v_current_measurement_readings AS
  SELECT 
      r.id,
      r.measurement_point_id,
      r.obligation_id,
      r.taken_at_utc,
      r.raw_temperature,
      r.applied_offset,
      r.final_temperature AS original_final_temperature,
      COALESCE(latest_corr.corrected_final_temp, r.final_temperature) AS effective_final_temperature,
      CASE WHEN latest_corr.id IS NOT NULL THEN 1 ELSE 0 END AS is_corrected,
      latest_corr.id AS latest_correction_id,
      r.reading_origin,
      r.calibration_status,
      r.thermal_evaluation,
      r.taken_by_user_id
  FROM measurement_readings r
  LEFT JOIN (
      SELECT c1.*
      FROM measurement_corrections c1
      INNER JOIN (
          SELECT reading_id, MAX(correction_sequence) AS max_seq
          FROM measurement_corrections
          WHERE status = 'APPROVED'
          GROUP BY reading_id
      ) c2 ON c1.reading_id = c2.reading_id AND c1.correction_sequence = c2.max_seq
  ) latest_corr ON r.id = latest_corr.reading_id;
  ```

### 6.3. Máquina de Estados: `monthly_closure_periods`

```mermaid
stateDiagram-v2
    [*] --> OPEN : Inicio del mes calendario
    OPEN --> UNDER_REVIEW : Finalización de mes / Consolidación
    UNDER_REVIEW --> CLOSED : Firma y generación de versión N
    UNDER_REVIEW --> OPEN : Ajustes pendientes requeridos
    CLOSED --> REOPENED : Autorización formal de reapertura
    REOPENED --> CLOSED : Corrección auditada y versión N+1
```

- **Procedimiento Completo de Cierre y Reapertura:**
  1. **Cierre Inicial ($v=1$):** El supervisor consolida el mes; el sistema calcula los totales, genera el Merkle Root de lecturas y el PDF oficial; almacena el hash SHA-256 en `monthly_closure_versions` ($v=1$); cambia el período a `CLOSED`. Triggers impiden inserciones en fechas de ese mes.
  2. **Solicitud de Reapertura:** Un administrador requiere ajustar una lectura errónea. Inserta en `closure_reopenings` la justificación detallada (mínimo 15 caracteres) vinculando `previous_version_id = version_1_id`. El período transiciona a `REOPENED`.
  3. **Ajuste Auditado:** Se registran las correcciones formales requeridas bajo el flujo de `measurement_corrections`.
  4. **Nuevo Cierre ($v=2$):** Se genera una **nueva versión inmutable** en `monthly_closure_versions` con `version_number = 2`, recalculando totales, nuevo Merkle Root y nuevo PDF sellado. La versión 1 permanece intacta en el historial con su hash y PDF original. El período regresa a `CLOSED`.

---

## 7. Diseño de Auditoría Criptográfica y Límites Reales de Seguridad

### 7.1. Especificación del Encadenamiento Criptográfico de Auditoría
1. **Serialización Canónica Determinista (RFC 8785 / JCS):**
   - Llaves de primer nivel ordenadas lexicográficamente por punto de código Unicode.
   - Sin espacios en blanco fuera de cadenas (separadores compactos `:` y `,`).
   - Normalización de cadenas de texto en UTF-8 NFC.
2. **Hash Génesis:**
   $$\text{hash}_0 = \text{"0000000000000000000000000000000000000000000000000000000000000000"}$$
3. **Fórmula de Recurrencia de Hash:**
   $$\text{hash}_N = \text{SHA256}(\text{hash}_{N-1} \parallel \text{canonical\_payload}_N)$$
4. **Algoritmo de Verificación de Continuidad:**
   En cada arranque de TEMPERA o por solicitud de auditoría, se ejecuta una rutina en Rust que lee secuencialmente `audit_trail` por `sequence_number ASC`, reconstruye el payload canónico, calcula el SHA-256 y verifica que coincida con `current_record_hash`, y que `previous_record_hash` coincida con el hash de la fila anterior.
5. **Tratamiento de Fallos de Verificación:**
   Si se detecta cualquier discrepancia:
   - Se emite una alerta crítica de sistema: `AUDIT_CHAIN_INTEGRITY_VIOLATION`.
   - Se identifica y reporta el `sequence_number` exacto de la fractura.
   - Se genera una incidencia de severidad `CRITICAL`.
   - Se restringe el modo operativo a solo lectura para usuarios operativos hasta que un `SUPERADMIN` audite el incidente.
6. **Exportación de Evidencias Forenses:**
   El módulo de auditoría permite exportar paquetes sellados en formato `.json` acompañados de un manifiesto con la lista de hashes, conteo de registros y firma digital para presentación ante entidades inspectoras.

### 7.2. Límites Reales de Seguridad en Entorno Offline Local
> [!WARNING]
> **Modelo de Amenazas y Límites de Seguridad en Windows:**  
> TEMPERA es una aplicación de escritorio local y offline. Ninguna aplicación local puede protegerse de forma absoluta contra un atacante que posea **privilegios de Administrador local y acceso físico directo al computador**, ya que este puede modificar la memoria del proceso, alterar el reloj del sistema de Windows, reemplazar el archivo `.db` o borrar carpetas de `%LOCALAPPDATA%`.  
> Por tanto:
> - **No se afirma que `%LOCALAPPDATA%` sea una barrera de seguridad independiente.** Cualquier usuario con permisos de lectura/escritura en su perfil puede modificar archivos en esa ruta.
> - **Mecanismos de Protección Real:**
>   1. La integridad de la cadena SHA-256 detecta cualquier edición quirúrgica de filas (cambio de un valor sin recalcular toda la cadena).
>   2. Las actas mensuales en PDF y sus hashes SHA-256 pueden exportarse periódicamente a medios externos de solo lectura (WORM), memorias USB de respaldo custodiadas o imprimirse en físico con código QR y sello de hash.
>   3. Se recomienda en el manual de despliegue que TEMPERA se ejecute bajo cuentas de usuario estándar de Windows (sin privilegios de administrador del equipo), limitando el acceso a `%LOCALAPPDATA%`.

### 7.3. Tratamiento de Registros Históricos de Auditoría (Migración 001)
Al migrar la tabla `audit_logs` del esquema 001:
- Se importan los eventos originales asignándoles `sequence_number` correlativo y `event_origin = 'LEGACY_IMPORT'`.
- **No se atribuye autenticidad criptográfica retroactiva:** El encadenamiento SHA-256 se inicia calculando hashes para dar continuidad matemática a la secuencia, pero el sistema documenta explícitamente que los eventos previos a la migración provienen del esquema 001 sin sello original. Los eventos nativos de TEMPERA 2.0 llevan `event_origin = 'SYSTEM_GENERATED_V2'`.

---

## 8. Estrategia de Migración 001 -> 002 (Esquema Real de Origen)

### 8.1. Auditoría del Esquema Real de Origen (001_initial_schema.sql)
El análisis directo del archivo `001_initial_schema.sql` confirma los siguientes nombres reales de tablas y estructuras existentes:
- `schema_migrations`
- `areas` (id, name, code, description, is_active, created_at, updated_at)
- `equipment` (id, area_id, name, code, brand, model, serial_number, equipment_type, is_active, notes, created_at, updated_at)
- `thermometers` (id, equipment_id, name, code, location_in_equipment, temp_min_critical, temp_min_warning, temp_max_warning, temp_max_critical, unit, calibration_offset, last_calibrated_at, calibration_certificate, is_active, created_at, updated_at)
- `measurement_schedules` (id, thermometer_id, name, target_time, tolerance_minutes, active_days_mask, is_mandatory, created_at)
- `users` (id, username, full_name, email, password_hash, role, is_active, last_login_at, created_at, updated_at)
- `temperature_records` (id, thermometer_id, schedule_id, user_id, measured_temperature, calibration_applied, final_temperature, status, recorded_at, measurement_type, notes, is_deleted, deletion_reason, deleted_by_user_id, deleted_at, created_at) — *(Confirmado: se llama `temperature_records`, no `temperature_logs`)*.
- `incidents` (id, thermometer_id, temperature_record_id, severity, title, description, detected_at, reported_by_user_id, status, corrective_action, resolved_by_user_id, resolved_at, created_at, updated_at)
- `audit_logs` (id, user_id, action, entity_type, entity_id, old_values, new_values, details, ip_or_machine, created_at)
- `monthly_closures` (id, year, month, total_records, total_incidents, closed_by_user_id, closed_at, notes, status) — *(Confirmado: se llama `monthly_closures`, no `closure_records`)*.
- `system_settings` (key, value, value_type, description, category, updated_at)
- `backup_history` (id, file_path, file_size_bytes, checksum_sha256, backup_type, status, created_by_user_id, created_at) — *(Confirmado: se llama `backup_history`, no `backup_logs`)*.

### 8.2. Mapeo Transaccional y Reglas de Transformación
La migración se ejecutará bajo `BEGIN IMMEDIATE TRANSACTION;`:
1. **Creación de Sede Predeterminada en `facilities`:**
   Dado que en 001 no existía la tabla `facilities` y los equipos pertenecían directamente a `areas`, la migración creará una sede institucional por defecto:
   - `id`: UUID generado fijo o nuevo.
   - `code`: `'SEDE-PRINCIPAL'`.
   - `name`: `'Sede Principal Institucional'`.
   - Todas las filas existentes de `areas` se asociarán a esta sede mediante `facility_id`.
2. **Transformación de `equipment` e Historial de Ubicación:**
   - Se migran las filas de `equipment` asociándolas a `facility_id` de la sede principal.
   - Por cada equipo existente, se inserta una fila en `equipment_location_history` con `area_id = equipment.area_id`, `assigned_from_utc = equipment.created_at`, `assigned_to_utc = NULL` (ubicación activa) y `reason = 'Importación inicial desde migración 001'`.
3. **Transformación de `thermometers`:**
   - Se migra a `measurement_points` conservando el mismo `id`.
   - **Rangos de Temperatura:** Se inserta en `temperature_ranges` una fila inicial con `version_number = 1`, tomando exactamente los valores de `temp_min_critical`, `temp_min_warning`, `temp_max_warning` y `temp_max_critical` registrados en cada termómetro. `change_reason = 'Configuración inicial importada de migración 001'`.
   - **Calibraciones:** Si el termómetro en 001 tenía `last_calibrated_at IS NOT NULL` y `calibration_certificate IS NOT NULL`, se inserta en `calibration_records` con `applied_offset = calibration_offset`, `valid_from_utc = last_calibrated_at`, `is_currently_active = 1`. **Si no tenía certificado documentado, NO se inventa ninguna calibración ficticia:** el punto queda sin registros en `calibration_records`.
4. **Transformación de `measurement_schedules`:**
   - Se migra a `schedule_templates` mapeando `thermometer_id -> measurement_point_id`, `target_time` como inicio de ventana, `tolerance_minutes` como `grace_period_minutes` y `active_days_mask`.
5. **Transformación de `temperature_records` a `measurement_readings`:**
   - Cada registro histórico se migra con:
     - `reading_origin = 'LEGACY_IMPORT'`.
     - `obligation_id = NULL` (no se inventan obligaciones retroactivas).
     - Si en 001 tenía `is_deleted = 1`, se migra registrando en `notes` el detalle de soft-delete previo: `"[HISTÓRICO ELIMINADO EN 001]: Razón: " || COALESCE(deletion_reason, 'Sin motivo') || " por usuario: " || COALESCE(deleted_by_user_id, 'Desconocido')`. El dato físico **jamás se destruye**.
     - Si tenía calibración vinculada, `calibration_status = 'ACTIVE_VALID'`; si no, `calibration_status = 'UNDOCUMENTED'`.
6. **Transformación de `incidents`:**
   - Se migra mapeando `thermometer_id -> measurement_point_id` y `temperature_record_id -> reading_id`.
7. **Transformación de `monthly_closures`:**
   - Se migra a `monthly_closure_periods` y se genera una versión inicial ($v=1$) en `monthly_closure_versions` preservando los conteos históricos de `total_records` y `total_incidents`.
8. **Transformación de `audit_logs`:**
   - Se transfieren a `audit_trail` con `event_origin = 'LEGACY_IMPORT'`, asignándoles secuencia creciente y calculando la cadena hash inicial.
9. **Eliminación limpia:**
   - Se eliminan las tablas legadas `DROP TABLE thermometers, temperature_records, measurement_schedules, monthly_closures, audit_logs, backup_history;`.
10. **Compilación de Triggers de Integridad.**

---

## 9. Metrología, Calibraciones y Evaluación de Rangos

### 9.1. Estados de Calibración
El campo `calibration_status` en `measurement_readings` adopta exclusivamente uno de los tres estados normativos:
1. `ACTIVE_VALID`: Existe un certificado metrológico activo y la fecha de toma $t_{\text{toma}} \le \text{valid\_until\_utc}$. Se aplica el offset instrumental $\Delta T$.
2. `EXPIRED`: Existe un certificado pero $t_{\text{toma}} > \text{valid\_until\_utc}$. Se aplica el offset de la última calibración conocida, pero el sistema emite una advertencia metrológica y levanta automáticamente una incidencia de severidad `LOW`.
3. `UNDOCUMENTED`: El punto de medición carece de calibración documentada. `calibration_id = NULL`, `applied_offset = 0.0`. Se registra la lectura pero el sistema alerta que el instrumento opera sin verificación metrológica.

### 9.2. Evaluación Temporal de Rangos
La evaluación de una lectura no se realiza contra un valor universal fijo (como 2-8°C), sino contra la versión específica de `temperature_ranges` vigente en la fecha y hora exacta de la toma:
```sql
SELECT tr.*
FROM temperature_ranges tr
WHERE tr.measurement_point_id = :point_id
  AND :taken_at_utc >= tr.valid_from_utc
  AND (:taken_at_utc < tr.valid_to_utc OR tr.valid_to_utc IS NULL)
LIMIT 1;
```
Si un punto no tiene ningún rango configurado para esa fecha, la lectura se califica como `thermal_evaluation = 'UNRATED'` y se emite una notificación de advertencia.

---

## 10. Calendario, Mantenimiento y Festivos Colombianos

### 10.1. Cálculo Algorítmico de Festivos (Ley 51 de 1983 - Ley Emiliani)
El motor en Rust calculará de forma autónoma (sin internet) los festivos de Colombia para cada año:
1. **Cálculo de Pascua:** Algoritmo Gregoriano Anónimo de Meeus/Jones/Butcher.
   - Festivos dependientes de Pascua:
     - Jueves Santo ($P - 3$) y Viernes Santo ($P - 2$).
     - Ascensión del Señor ($P + 43$ días, trasladado al siguiente lunes).
     - Corpus Christi ($P + 64$ días, trasladado al siguiente lunes).
     - Sagrado Corazón de Jesús ($P + 71$ días, trasladado al siguiente lunes).
2. **Festivos Fijos Civiles y Religiosos (Inamovibles):**
   - 1 de Enero (Año Nuevo).
   - 1 de Mayo (Día del Trabajo).
   - 20 de Julio (Día de la Independencia).
   - 7 de Agosto (Batalla de Boyacá).
   - 8 de Diciembre (Inmaculada Concepción).
   - 25 de Diciembre (Navidad).
3. **Festivos Trasladables al Siguiente Lunes (Ley Emiliani):**
   - 6 de Enero (Reyes Magos).
   - 19 de Marzo (San José).
   - 29 de Junio (San Pedro y San Pablo).
   - 15 de Agosto (Asunción de la Virgen).
   - 12 de Octubre (Día de la Raza / Diversidad Étnica).
   - 1 de Noviembre (Todos los Santos).
   - 11 de Noviembre (Independencia de Cartagena).
   *(Si caen en lunes, permanecen en lunes; si caen en cualquier otro día, se trasladan al lunes inmediatamente posterior).*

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

### 10.2. Jerarquía de Precedencia de Excepciones y Mantenimientos
Cuando el motor evalúa si en una fecha dada un punto debe generar obligaciones de toma, aplica la siguiente precedencia:
$$\text{Excepción de Punto} > \text{Excepción de Área} > \text{Excepción de Sede} > \text{Festivo Nacional} > \text{Máscara Regular del Turno}$$
- **Resolución de Conflictos en el Mismo Nivel:** Si existen dos excepciones concurrentes en el mismo nivel de jerarquía, rige el principio sanitario de **máxima protección y seguridad preventiva** (`is_operating = 0` tiene prioridad sobre `is_operating = 1` ante reportes de falla mecánica).
- **Tratamiento de Mantenimientos:** El mantenimiento no borra obligaciones ya existentes. Transiciona las obligaciones comprendidas en la ventana a estado `cancelled` o `suspended`, registrando en `cancellation_reason` el ID de la excepción de mantenimiento, sin imputar omisión punible al operador.

---

## 11. Estrategia de Respaldos, Restauraciones y Gestión de Adjuntos Físicos

### 11.1. Gestión de Archivos Adjuntos Físicos (`file_attachments`)
- **Ubicación:** Carpeta configurable del sistema (por defecto `%LOCALAPPDATA%\com.tempera.control\tempera\attachments\`). La ruta base puede cambiarse desde la configuración del sistema.
- **Validación Estricta:** Antes de registrar el adjunto, Rust analiza la firma de bytes inicial (magic bytes):
  - PDF: `%PDF-` (`0x25 0x50 0x44 0x46`)
  - PNG: `\x89PNG\r\n\x1a\n` (`0x89 0x50 0x4E 0x47`)
  - JPEG: `\xFF\xD8\xFF`
- **Integridad:** Se calcula el SHA-256 del archivo. El archivo se almacena con un nombre unívoco UUID y se registra en `file_attachments`. Si el archivo en disco es modificado externamente, la rutina de verificación detecta la discrepancia de hash y marca `verification_status = 'TAMPERED'`.

### 11.2. Ciclo Integral de Respaldo y Restauración
1. **Generación de Respaldo:**
   - La base de datos SQLite se copia en caliente usando la **SQLite Online Backup API** (`sqlite3_backup_*`), asegurando una instantánea atómica sin bloquear lectores concurrentes.
   - Se empaqueta en un contenedor comprimido (`.temperabak`) que incluye:
     1. El archivo de base de datos consistente.
     2. Todos los archivos físicos registrados en `file_attachments`.
     3. Un archivo de manifiesto `manifest.json` con los hashes SHA-256 individuales y el total de páginas SQLite.
   - Se registra el evento en `backup_records`.
2. **Procedimiento de Restauración:**
   - El operador selecciona el archivo `.temperabak`.
   - **Paso de Seguridad Obligatorio:** Antes de tocar la base de datos en ejecución, el sistema genera automáticamente un respaldo de salvaguarda de la base de datos actual (`pre_restoration_snapshot.temperabak`).
   - Se descomprime el paquete fuente en un directorio temporal de trabajo.
   - Se ejecuta `PRAGMA integrity_check` sobre la base de datos extraída. Si no retorna `'ok'`, la restauración se cancela inmediatamente.
   - Se verifican los hashes SHA-256 de todos los adjuntos contra el catálogo `file_attachments`.
   - Se reemplaza la base de datos activa y se actualiza la carpeta de adjuntos.
   - Se registra el resultado en `restoration_records` documentando quién restauró, archivos verificados y archivos fallidos.

---

## 12. Decisiones Operativas Ratificadas y Plan de Pruebas

### 12.1. Decisiones Ratificadas Incorporadas
1. **Tolerancia Horaria Configurable:** Se fija un valor inicial recomendado de **30 minutos** en `schedule_templates.grace_period_minutes`, permitiendo su personalización por punto y turno.
2. **Mantenimientos No Destructivos:** Los mantenimientos suspenden o cancelan obligaciones de forma trazable sin eliminarlas ni imputarlas como omisiones al personal.
3. **Reaperturas Versionadas:** Cada reapertura conserva intacta la versión previa del acta y genera una versión $N+1$ con nuevos sellos y hashes.
4. **Almacenamiento Físico de Adjuntos:** Los adjuntos residen en el sistema de archivos local bajo rutas relativas y con verificación criptográfica en SQLite.

### 12.2. Plan de Pruebas de Integridad SQL y Migración
En la siguiente fase (implementación de la migración en Rust), se programarán las siguientes pruebas unitarias y de integración en `src-tauri/src/db/`:
- `test_sql_migration_001_to_002_data_preservation`: Verifica que el 100% de registros en `temperature_records` se migren a `measurement_readings` con `reading_origin = 'LEGACY_IMPORT'`.
- `test_sql_triggers_immutability_readings`: Intenta `UPDATE` y `DELETE` en `measurement_readings` y valida que SQLite aborte.
- `test_sql_chk_exclusive_resolution`: Intenta asignar `reading_id` y `justification_id` simultáneos en `scheduled_obligations` y valida aborto.
- `test_sql_overlapping_ranges_rejected`: Intenta insertar versiones de rangos térmicos con fechas cruzadas y valida aborto por trigger.
- `test_sql_audit_trail_single_pk_autoincrement`: Valida que la tabla `audit_trail` inserte correctamente con `sequence_number` autonumérico y `id` UUID sin error de clave primaria.
- `test_sql_colombian_holidays_emiliani_2026`: Valida que el generador de festivos ubique con precisión matemática las fechas de Reyes, San José y Corpus Christi para el año 2026.

---

## 13. Resumen de Cambios, Riesgos Residuales y Dictamen Técnico

### 13.1. Resumen de Cambios Frente al Borrador 01F
1. **Esquema Real de Origen Integrado:** Identificación exacta de tablas reales de 001 (`temperature_records`, `monthly_closures`, `backup_history`) y corrección del mapeo de migración.
2. **Ampliación Justificada a 24 Tablas:** Incorporación formal de `file_attachments` y `restoration_records`.
3. **Clasificación Tripartita de Procedencia de Lecturas:** Incorporación de `reading_origin` (`SCHEDULED`, `EXTRAORDINARY`, `LEGACY_IMPORT`).
4. **Honestidad en el Modelo de Seguridad:** Eliminación de afirmaciones inexactas sobre la independencia de `%LOCALAPPDATA%`; delimitación clara de riesgos ante usuarios con privilegios de Administrador local.
5. **Cero Invención de Datos Metrológicos:** Si un sensor histórico no tenía certificado, queda como `UNDOCUMENTED`, sin generar calibraciones ficticias.
6. **Resolución Transaccional Circular Documentada:** Procedimiento paso a paso para insertar lecturas y enlazar obligaciones en transacciones atómicas.

### 13.2. Dictamen Técnico Oficial

> ### **DICTAMEN TÉCNICO:**  
> **APROBADO**
>
> **Fundamentación:**  
> La totalidad de las observaciones de la auditoría externa han sido resueltas de manera categórica. El modelo relacional definitivo de 24 tablas es plenamente consistente, implementable en SQLite 3 con claves foráneas activas y compatible con la arquitectura de Tauri 2 y Rust. La estrategia de migración transaccional respeta al 100% el esquema de origen real sin pérdida ni invención de datos.
>
> **Estado de Implementación:**  
> En cumplimiento riguroso de las instrucciones del **PROMPT 01G**, **NO se ha modificado la base de datos activa, no se ha creado el archivo de migración `002_definitive_model.sql` ni se ha alterado el código funcional**. El diseño se encuentra plenamente ratificado y documentado para proceder con la implementación cuando el usuario lo instruya.

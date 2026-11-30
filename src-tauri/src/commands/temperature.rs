use tauri::State;
use uuid::Uuid;
use crate::db::DbState;
use crate::error::TemperaError;
use crate::models::{NewRecordInput, TemperatureRecord};

#[tauri::command]
pub fn record_temperature(
    db: State<DbState>,
    input: NewRecordInput,
    session_token: String,
) -> Result<TemperatureRecord, String> {
    if session_token.trim().is_empty() {
        return Err("Acceso denegado: Se requiere sesión autenticada.".to_string());
    }

    db.with_write_conn(|conn| {
        // Validación obligatoria de RBAC en backend con alcance sobre el punto de medición
        let target = crate::auth::rbac::TargetResource::MeasurementPoint(input.thermometer_id.clone());
        let auth_ctx = crate::auth::rbac::authorize_action(conn, &session_token, "measurements:create", Some(&target))?;
        let actor_user_id = auth_ctx.user_id;
        let actor_username = auth_ctx.username;

        // 1. Obtener configuración térmica individual del termómetro
        let (t_name, eq_name, min_crit, min_warn, max_warn, max_crit, offset): (
            String,
            String,
            f64,
            f64,
            f64,
            f64,
            f64,
        ) = conn
            .query_row(
                "SELECT t.name, e.name, t.temp_min_critical, t.temp_min_warning, t.temp_max_warning, t.temp_max_critical, t.calibration_offset
                 FROM thermometers t
                 JOIN equipment e ON t.equipment_id = e.id
                 WHERE t.id = ?1 AND t.is_active = 1",
                [&input.thermometer_id],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                        row.get(6)?,
                    ))
                },
            )
            .map_err(|_| TemperaError::NotFound(format!("Termómetro no encontrado o inactivo: {}", input.thermometer_id)))?;

        // 2. Calcular temperatura final con calibración aplicada
        let final_temp = input.measured_temperature + offset;

        // 3. Determinar estado térmico según los rangos individuales configurados
        let (status, severity_for_incident) = if final_temp < min_crit || final_temp > max_crit {
            ("critical", Some("critical"))
        } else if final_temp < min_warn || final_temp > max_warn {
            ("warning", Some("warning"))
        } else {
            ("optimal", None)
        };

        let record_id = format!("rec-{}", Uuid::new_v4());
        let now = chrono::Local::now().to_rfc3339();

        // 4. Transacción atómica: registro + posible incidencia + auditoría
        let tx = conn.transaction()?;

        tx.execute(
            "INSERT INTO temperature_records (
                id, thermometer_id, schedule_id, user_id, measured_temperature,
                calibration_applied, final_temperature, status, recorded_at, notes
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            (
                &record_id,
                &input.thermometer_id,
                &input.schedule_id,
                &actor_user_id,
                input.measured_temperature,
                offset,
                final_temp,
                status,
                &now,
                &input.notes,
            ),
        )?;

        // Si se disparó advertencia o estado crítico, registrar incidencia automática
        if let Some(sev) = severity_for_incident {
            let incident_id = format!("inc-{}", Uuid::new_v4());
            let incident_title = format!("Desviación de temperatura en {} ({})", t_name, eq_name);
            let incident_desc = format!(
                "Temperatura registrada: {:.2}°C (Medido: {:.2}°C, Calib: {:.2}°C). Rango óptimo esperado: [{:.2}°C a {:.2}°C]. Severidad: {}.",
                final_temp, input.measured_temperature, offset, min_warn, max_warn, sev
            );

            tx.execute(
                "INSERT INTO incidents (
                    id, thermometer_id, temperature_record_id, severity, title,
                    description, detected_at, reported_by_user_id, status
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'open')",
                (
                    &incident_id,
                    &input.thermometer_id,
                    &record_id,
                    sev,
                    &incident_title,
                    &incident_desc,
                    &now,
                    &actor_user_id,
                ),
            )?;
        }

        // Registrar en auditoría
        let audit_id = format!("aud-{}", Uuid::new_v4());
        tx.execute(
            "INSERT INTO audit_logs (id, user_id, action, entity_type, entity_id, details)
             VALUES (?1, ?2, 'RECORD_TEMPERATURE', 'temperature_record', ?3, ?4)",
            (
                &audit_id,
                &actor_user_id,
                &record_id,
                format!("Medición registrada: {:.2}°C | Estado: {}", final_temp, status),
            ),
        )?;

        tx.commit()?;

        Ok(TemperatureRecord {
            id: record_id,
            thermometer_id: input.thermometer_id,
            thermometer_name: Some(t_name),
            equipment_name: Some(eq_name),
            schedule_id: input.schedule_id,
            user_id: actor_user_id,
            user_name: Some(actor_username),
            measured_temperature: input.measured_temperature,
            calibration_applied: offset,
            final_temperature: final_temp,
            status: status.to_string(),
            recorded_at: now,
            measurement_type: "manual".to_string(),
            notes: input.notes,
        })
    })
    .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn get_recent_records(
    db: State<DbState>,
    limit: i64,
    session_token: String,
) -> Result<Vec<TemperatureRecord>, String> {
    if session_token.trim().is_empty() {
        return Err("Acceso denegado: Se requiere sesión autenticada.".to_string());
    }

    db.with_write_conn(|conn| {
        // Validación obligatoria de RBAC en backend
        let auth_ctx = crate::auth::rbac::authorize_action(conn, &session_token, "measurements:read", None)?;

        let query = "
            SELECT r.id, r.thermometer_id, t.name, e.name, r.schedule_id, r.user_id, u.full_name,
                    r.measured_temperature, r.calibration_applied, r.final_temperature,
                    r.status, r.recorded_at, r.measurement_type, r.notes
            FROM temperature_records r
            JOIN thermometers t ON r.thermometer_id = t.id
            JOIN equipment e ON t.equipment_id = e.id
            JOIN users u ON r.user_id = u.id
            LEFT JOIN equipment_location_history loc ON loc.equipment_id = e.id
              AND loc.assigned_from_utc <= r.recorded_at
              AND (loc.assigned_to_utc IS NULL OR loc.assigned_to_utc > r.recorded_at)
            LEFT JOIN areas loc_a ON loc.area_id = loc_a.id
            WHERE r.is_deleted = 0
              AND (?1 = 1 OR (
                  loc.area_id IS NOT NULL AND loc_a.is_active = 1 AND EXISTS (
                      SELECT 1 FROM user_authorization_scopes s
                      WHERE s.user_id = ?2
                        AND s.is_active = 1
                        AND (
                            s.scope_type = 'GLOBAL'
                            OR (s.scope_type = 'FACILITY' AND s.facility_id = loc_a.facility_id)
                            OR (s.scope_type = 'AREA' AND s.area_id = loc.area_id)
                            OR (s.scope_type = 'EQUIPMENT' AND s.equipment_id = e.id)
                            OR (s.scope_type = 'POINT' AND s.measurement_point_id = t.id)
                        )
                  )
              ))
            ORDER BY r.recorded_at DESC
            LIMIT ?3";

        let mut stmt = conn.prepare(query)?;
        let rows = stmt.query_map(
            rusqlite::params![auth_ctx.is_global() as i64, auth_ctx.user_id, limit],
            |row| {
                Ok(TemperatureRecord {
                    id: row.get(0)?,
                    thermometer_id: row.get(1)?,
                    thermometer_name: row.get(2)?,
                    equipment_name: row.get(3)?,
                    schedule_id: row.get(4)?,
                    user_id: row.get(5)?,
                    user_name: row.get(6)?,
                    measured_temperature: row.get(7)?,
                    calibration_applied: row.get(8)?,
                    final_temperature: row.get(9)?,
                    status: row.get(10)?,
                    recorded_at: row.get(11)?,
                    measurement_type: row.get(12)?,
                    notes: row.get(13)?,
                })
            },
        )?;

        let mut result = Vec::new();
        for row in rows {
            result.push(row?);
        }
        Ok(result)
    })
    .map_err(|e| e.to_string())
}

use tauri::State;
use crate::db::DbState;
use crate::models::{Area, Equipment, Thermometer};

#[tauri::command]
pub fn get_areas(db: State<DbState>) -> Result<Vec<Area>, String> {
    db.with_read_conn(|conn| {
        let mut stmt = conn.prepare("SELECT id, name, code, description, is_active, created_at FROM areas ORDER BY name ASC")?;

        let rows = stmt.query_map([], |row| {
            Ok(Area {
                id: row.get(0)?,
                name: row.get(1)?,
                code: row.get(2)?,
                description: row.get(3)?,
                is_active: row.get::<_, i64>(4)? == 1,
                created_at: row.get(5)?,
            })
        })?;

        let mut list = Vec::new();
        for r in rows {
            list.push(r?);
        }
        Ok(list)
    })
    .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn get_equipment_by_area(db: State<DbState>, area_id: Option<String>) -> Result<Vec<Equipment>, String> {
    db.with_read_conn(|conn| {
        let query = match area_id {
            Some(_) => {
                "SELECT e.id, e.area_id, a.name, e.name, e.code, e.brand, e.model, e.serial_number, e.equipment_type, e.is_active, e.notes, e.created_at
                 FROM equipment e
                 JOIN areas a ON e.area_id = a.id
                 WHERE e.area_id = ?1
                 ORDER BY e.name ASC"
            }
            None => {
                "SELECT e.id, e.area_id, a.name, e.name, e.code, e.brand, e.model, e.serial_number, e.equipment_type, e.is_active, e.notes, e.created_at
                 FROM equipment e
                 JOIN areas a ON e.area_id = a.id
                 ORDER BY e.name ASC"
            }
        };

        let mut stmt = conn.prepare(query)?;
        let rows_res = if let Some(ref aid) = area_id {
            stmt.query_map([aid], map_equipment_row)
        } else {
            stmt.query_map([], map_equipment_row)
        };

        let rows = rows_res?;
        let mut list = Vec::new();
        for r in rows {
            list.push(r?);
        }
        Ok(list)
    })
    .map_err(|e| e.to_string())
}

fn map_equipment_row(row: &rusqlite::Row) -> rusqlite::Result<Equipment> {
    Ok(Equipment {
        id: row.get(0)?,
        area_id: row.get(1)?,
        area_name: row.get(2)?,
        name: row.get(3)?,
        code: row.get(4)?,
        brand: row.get(5)?,
        model: row.get(6)?,
        serial_number: row.get(7)?,
        equipment_type: row.get(8)?,
        is_active: row.get::<_, i64>(9)? == 1,
        notes: row.get(10)?,
        created_at: row.get(11)?,
    })
}

#[tauri::command]
pub fn get_thermometers(db: State<DbState>, equipment_id: Option<String>) -> Result<Vec<Thermometer>, String> {
    db.with_read_conn(|conn| {
        let query = match equipment_id {
            Some(_) => {
                "SELECT t.id, t.equipment_id, e.name, t.name, t.code, t.location_in_equipment,
                        t.temp_min_critical, t.temp_min_warning, t.temp_max_warning, t.temp_max_critical,
                        t.unit, t.calibration_offset, t.is_active, t.created_at
                 FROM thermometers t
                 JOIN equipment e ON t.equipment_id = e.id
                 WHERE t.equipment_id = ?1
                 ORDER BY t.name ASC"
            }
            None => {
                "SELECT t.id, t.equipment_id, e.name, t.name, t.code, t.location_in_equipment,
                        t.temp_min_critical, t.temp_min_warning, t.temp_max_warning, t.temp_max_critical,
                        t.unit, t.calibration_offset, t.is_active, t.created_at
                 FROM thermometers t
                 JOIN equipment e ON t.equipment_id = e.id
                 ORDER BY t.name ASC"
            }
        };

        let mut stmt = conn.prepare(query)?;
        let rows_res = if let Some(ref eid) = equipment_id {
            stmt.query_map([eid], map_thermometer_row)
        } else {
            stmt.query_map([], map_thermometer_row)
        };

        let rows = rows_res?;
        let mut list = Vec::new();
        for r in rows {
            list.push(r?);
        }
        Ok(list)
    })
    .map_err(|e| e.to_string())
}

fn map_thermometer_row(row: &rusqlite::Row) -> rusqlite::Result<Thermometer> {
    Ok(Thermometer {
        id: row.get(0)?,
        equipment_id: row.get(1)?,
        equipment_name: row.get(2)?,
        name: row.get(3)?,
        code: row.get(4)?,
        location_in_equipment: row.get(5)?,
        temp_min_critical: row.get(6)?,
        temp_min_warning: row.get(7)?,
        temp_max_warning: row.get(8)?,
        temp_max_critical: row.get(9)?,
        unit: row.get(10)?,
        calibration_offset: row.get(11)?,
        is_active: row.get::<_, i64>(12)? == 1,
        created_at: row.get(13)?,
    })
}

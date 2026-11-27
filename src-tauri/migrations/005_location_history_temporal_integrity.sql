-- ==============================================================================
-- TEMPERA — MIGRACIÓN 005: INTEGRIDAD TEMPORAL DE HISTORIAL DE UBICACIÓN
--
-- Garantiza:
-- 1. Intervalos consistentes: assigned_to_utc > assigned_from_utc cuando no es NULL.
-- 2. Ausencia de superposiciones temporales [assigned_from_utc, assigned_to_utc) para un mismo equipo.
-- 3. Inicio inclusivo y final exclusivo en traslados consecutivos.
-- ==============================================================================

-- 1. Validación de orden temporal en INSERT (assigned_to_utc > assigned_from_utc)
CREATE TRIGGER IF NOT EXISTS trg_equipment_location_validate_range_insert
BEFORE INSERT ON equipment_location_history
FOR EACH ROW
WHEN NEW.assigned_to_utc IS NOT NULL AND NEW.assigned_to_utc <= NEW.assigned_from_utc
BEGIN
    SELECT RAISE(ABORT, 'ERR_TEMPORAL_INVALID_RANGE: assigned_to_utc must be strictly after assigned_from_utc');
END;

-- 2. Validación de orden temporal en UPDATE
CREATE TRIGGER IF NOT EXISTS trg_equipment_location_validate_range_update
BEFORE UPDATE ON equipment_location_history
FOR EACH ROW
WHEN NEW.assigned_to_utc IS NOT NULL AND NEW.assigned_to_utc <= NEW.assigned_from_utc
BEGIN
    SELECT RAISE(ABORT, 'ERR_TEMPORAL_INVALID_RANGE: assigned_to_utc must be strictly after assigned_from_utc');
END;

-- 3. Prevención de intervalos superpuestos en INSERT para un mismo equipo
-- Dos intervalos [A_from, A_to) y [B_from, B_to) se superponen si:
-- A_from < B_to AND A_to > B_from (tratando NULL como infinito futuro '9999-12-31T23:59:59Z')
CREATE TRIGGER IF NOT EXISTS trg_equipment_location_prevent_overlap_insert
BEFORE INSERT ON equipment_location_history
FOR EACH ROW
WHEN EXISTS (
    SELECT 1 FROM equipment_location_history loc
    WHERE loc.equipment_id = NEW.equipment_id
      AND NEW.assigned_from_utc < COALESCE(loc.assigned_to_utc, '9999-12-31T23:59:59Z')
      AND COALESCE(NEW.assigned_to_utc, '9999-12-31T23:59:59Z') > loc.assigned_from_utc
)
BEGIN
    SELECT RAISE(ABORT, 'ERR_TEMPORAL_OVERLAP: Overlapping location interval detected for this equipment');
END;

-- 4. Prevención de intervalos superpuestos en UPDATE para un mismo equipo
CREATE TRIGGER IF NOT EXISTS trg_equipment_location_prevent_overlap_update
BEFORE UPDATE ON equipment_location_history
FOR EACH ROW
WHEN EXISTS (
    SELECT 1 FROM equipment_location_history loc
    WHERE loc.equipment_id = NEW.equipment_id
      AND loc.id != NEW.id
      AND NEW.assigned_from_utc < COALESCE(loc.assigned_to_utc, '9999-12-31T23:59:59Z')
      AND COALESCE(NEW.assigned_to_utc, '9999-12-31T23:59:59Z') > loc.assigned_from_utc
)
BEGIN
    SELECT RAISE(ABORT, 'ERR_TEMPORAL_OVERLAP: Overlapping location interval detected for this equipment');
END;

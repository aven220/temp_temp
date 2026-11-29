use std::fs::File;
use std::io::{Read, Seek, Write};
use std::path::Path;
use rusqlite::Connection;
use sha2::{Digest, Sha256};
use uuid::Uuid;
use crate::error::{TemperaError, TemperaResult};

#[cfg(windows)]
#[allow(non_camel_case_types)]
pub mod windows_security {
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;

    type BOOL = i32;
    type DWORD = u32;
    type LPVOID = *mut std::ffi::c_void;
    type LPCWSTR = *const u16;
    type PSECURITY_DESCRIPTOR = *mut std::ffi::c_void;
    type PACL = *mut std::ffi::c_void;
    type HANDLE = *mut std::ffi::c_void;

    #[repr(C)]
    pub struct SECURITY_ATTRIBUTES {
        pub nLength: DWORD,
        pub lpSecurityDescriptor: LPVOID,
        pub bInheritHandle: BOOL,
    }

    #[repr(C)]
    pub struct FILETIME {
        pub dwLowDateTime: DWORD,
        pub dwHighDateTime: DWORD,
    }

    #[repr(C)]
    pub struct BY_HANDLE_FILE_INFORMATION {
        pub dwFileAttributes: DWORD,
        pub ftCreationTime: FILETIME,
        pub ftLastAccessTime: FILETIME,
        pub ftLastWriteTime: FILETIME,
        pub dwVolumeSerialNumber: DWORD,
        pub nFileSizeHigh: DWORD,
        pub nFileSizeLow: DWORD,
        pub nNumberOfLinks: DWORD,
        pub nFileIndexHigh: DWORD,
        pub nFileIndexLow: DWORD,
    }

    const SDDL_REVISION_1: DWORD = 1;
    const SE_FILE_OBJECT: DWORD = 1;
    const DACL_SECURITY_INFORMATION: DWORD = 0x00000004;
    const PROTECTED_DACL_SECURITY_INFORMATION: DWORD = 0x80000000;

    #[link(name = "advapi32")]
    extern "system" {
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            StringSecurityDescriptor: LPCWSTR,
            StringSDRevision: DWORD,
            SecurityDescriptor: *mut PSECURITY_DESCRIPTOR,
            SecurityDescriptorSize: *mut DWORD,
        ) -> BOOL;

        fn SetNamedSecurityInfoW(
            pObjectName: LPCWSTR,
            ObjectType: DWORD,
            SecurityInfo: DWORD,
            psidOwner: LPVOID,
            psidGroup: LPVOID,
            pDacl: PACL,
            pSacl: PACL,
        ) -> DWORD;

        fn GetSecurityDescriptorDacl(
            pSecurityDescriptor: PSECURITY_DESCRIPTOR,
            lpbDaclPresent: *mut BOOL,
            pDacl: *mut PACL,
            lpbDaclDefaulted: *mut BOOL,
        ) -> BOOL;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn LocalFree(hMem: LPVOID) -> LPVOID;
        fn CreateDirectoryW(
            lpPathName: LPCWSTR,
            lpSecurityAttributes: *mut SECURITY_ATTRIBUTES,
        ) -> BOOL;
        fn GetLastError() -> DWORD;
        fn GetFileInformationByHandle(
            hFile: HANDLE,
            lpFileInformation: *mut BY_HANDLE_FILE_INFORMATION,
        ) -> BOOL;
        fn CloseHandle(hObject: HANDLE) -> BOOL;
        fn CreateFileW(
            lpFileName: LPCWSTR,
            dwDesiredAccess: DWORD,
            dwShareMode: DWORD,
            lpSecurityAttributes: *mut SECURITY_ATTRIBUTES,
            dwCreationDisposition: DWORD,
            dwFlagsAndAttributes: DWORD,
            hTemplateFile: HANDLE,
        ) -> HANDLE;
    }

    pub fn get_file_identity_from_handle(raw_handle: std::os::windows::io::RawHandle) -> Result<(u32, u64), String> {
        unsafe {
            let mut info: BY_HANDLE_FILE_INFORMATION = std::mem::zeroed();
            let ok = GetFileInformationByHandle(raw_handle as HANDLE, &mut info);
            if ok != 0 {
                let index = ((info.nFileIndexHigh as u64) << 32) | (info.nFileIndexLow as u64);
                Ok((info.dwVolumeSerialNumber, index))
            } else {
                Err(format!("GetFileInformationByHandle falló con error: {}", GetLastError()))
            }
        }
    }

    pub fn get_file_identity_by_path(path: &Path) -> Result<(u32, u64), String> {
        let path_w: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        const FILE_READ_ATTRIBUTES: DWORD = 0x0080;
        const FILE_SHARE_READ: DWORD = 0x00000001;
        const FILE_SHARE_WRITE: DWORD = 0x00000002;
        const FILE_SHARE_DELETE: DWORD = 0x00000004;
        const OPEN_EXISTING: DWORD = 3;
        const FILE_FLAG_BACKUP_SEMANTICS: DWORD = 0x02000000;
        const FILE_FLAG_OPEN_REPARSE_POINT: DWORD = 0x00200000;
        const INVALID_HANDLE_VALUE: HANDLE = -1isize as HANDLE;

        unsafe {
            let h = CreateFileW(
                path_w.as_ptr(),
                FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null_mut(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                std::ptr::null_mut(),
            );
            if h == INVALID_HANDLE_VALUE {
                return Err(format!("CreateFileW para identidad falló con error: {}", GetLastError()));
            }
            let res = get_file_identity_from_handle(h as _);
            CloseHandle(h);
            res
        }
    }

    // SDDL: DACL protegida (D:P) sin herencia de %TEMP%, con Full Access (FA),
    // Object Inherit (OI) y Container Inherit (CI) exclusivamente para:
    // - Propietario / Usuario actual (OW): Corresponde al SID de derechos del propietario
    //   (Owner Rights SID S-1-3-4, introducido en Windows Vista para restringir o conceder derechos
    //   al usuario que crea/posee el objeto).
    // - SYSTEM local (SY = S-1-5-18)
    // - Administradores integrados (BA = S-1-5-32-544)
    const SDDL_RESTRICTIVE: &str = "D:P(A;OICI;FA;;;OW)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)\0";

    /// Crea un directorio de forma 100% atómica aplicando el descriptor de seguridad restrictivo
    /// desde la llamada CreateDirectoryW, garantizando cero ventana de exposición de permisos heredados.
    pub fn create_dir_with_restrictive_acl(path: &Path) -> Result<(), String> {
        let path_w: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        let sddl: Vec<u16> = SDDL_RESTRICTIVE.encode_utf16().collect();

        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err("Falló ConvertStringSecurityDescriptorToSecurityDescriptorW al parsear SDDL".to_string());
        }

        let mut sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as DWORD,
            lpSecurityDescriptor: sd as LPVOID,
            bInheritHandle: 0,
        };

        let created = unsafe { CreateDirectoryW(path_w.as_ptr(), &mut sa) };
        let err = unsafe { GetLastError() };

        unsafe {
            LocalFree(sd as LPVOID);
        }

        if created != 0 {
            Ok(())
        } else {
            Err(format!("CreateDirectoryW falló con código {}", err))
        }
    }

    pub fn set_restrictive_acl_windows(path: &Path) -> Result<(), String> {
        let path_w: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        let sddl: Vec<u16> = SDDL_RESTRICTIVE.encode_utf16().collect();

        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err("Falló ConvertStringSecurityDescriptorToSecurityDescriptorW al parsear SDDL".to_string());
        }

        let mut dacl_present: BOOL = 0;
        let mut dacl: PACL = std::ptr::null_mut();
        let mut dacl_defaulted: BOOL = 0;
        let dacl_ok = unsafe {
            GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut dacl, &mut dacl_defaulted)
        };

        let result = if dacl_ok != 0 && dacl_present != 0 {
            let res = unsafe {
                SetNamedSecurityInfoW(
                    path_w.as_ptr(),
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    dacl,
                    std::ptr::null_mut(),
                )
            };
            if res == 0 {
                Ok(())
            } else {
                Err(format!("SetNamedSecurityInfoW falló con código {}", res))
            }
        } else {
            Err("GetSecurityDescriptorDacl no obtuvo un DACL válido".to_string())
        };

        unsafe {
            LocalFree(sd as LPVOID);
        }

        result
    }
}

/// Hooks de prueba deterministas aislados (activos EXCLUSIVAMENTE en #[cfg(test)])
#[cfg(test)]
pub mod test_hooks {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    pub type HookFn = Arc<dyn Fn(&std::path::Path) + Send + Sync>;

    static PRE_OPEN_HOOK: std::sync::RwLock<Option<HookFn>> = std::sync::RwLock::new(None);
    static POST_OPEN_HOOK: std::sync::RwLock<Option<HookFn>> = std::sync::RwLock::new(None);
    static MID_COPY_HOOK: std::sync::RwLock<Option<HookFn>> = std::sync::RwLock::new(None);
    static SIMULATE_COPY_IO_ERROR: AtomicBool = AtomicBool::new(false);

    pub fn set_pre_open_hook<F>(f: F)
    where
        F: Fn(&std::path::Path) + Send + Sync + 'static,
    {
        *PRE_OPEN_HOOK.write().unwrap() = Some(Arc::new(f));
    }

    pub fn set_post_open_hook<F>(f: F)
    where
        F: Fn(&std::path::Path) + Send + Sync + 'static,
    {
        *POST_OPEN_HOOK.write().unwrap() = Some(Arc::new(f));
    }

    pub fn set_mid_copy_hook<F>(f: F)
    where
        F: Fn(&std::path::Path) + Send + Sync + 'static,
    {
        *MID_COPY_HOOK.write().unwrap() = Some(Arc::new(f));
    }

    pub fn set_simulate_copy_io_error(val: bool) {
        SIMULATE_COPY_IO_ERROR.store(val, Ordering::SeqCst);
    }

    pub fn clear_all_hooks() {
        *PRE_OPEN_HOOK.write().unwrap() = None;
        *POST_OPEN_HOOK.write().unwrap() = None;
        *MID_COPY_HOOK.write().unwrap() = None;
        SIMULATE_COPY_IO_ERROR.store(false, Ordering::SeqCst);
    }

    pub(crate) fn trigger_pre_open(path: &std::path::Path) {
        if let Some(ref hook) = *PRE_OPEN_HOOK.read().unwrap() {
            hook(path);
        }
    }

    pub(crate) fn trigger_post_open(path: &std::path::Path) {
        if let Some(ref hook) = *POST_OPEN_HOOK.read().unwrap() {
            hook(path);
        }
    }

    pub(crate) fn trigger_mid_copy(path: &std::path::Path) {
        if let Some(ref hook) = *MID_COPY_HOOK.read().unwrap() {
            hook(path);
        }
    }

    pub(crate) fn should_simulate_copy_io_error() -> bool {
        SIMULATE_COPY_IO_ERROR.load(Ordering::SeqCst)
    }
}

/// Adquiere un bloqueo exclusivo por ejecución sobre el archivo `verify.lock` dentro del directorio temporal.
/// En Unix: Aplica `flock(LOCK_EX | LOCK_NB)` consultivo no bloqueante.
/// En Windows: Abre el descriptor con `share_mode = FILE_SHARE_DELETE` (4).
///   - Deniega `FILE_SHARE_READ` (1) y `FILE_SHARE_WRITE` (2): ningún otro proceso puede abrir para lectura o escritura.
///   - Concede `FILE_SHARE_DELETE` (4): permite que el proceso que retiene el handle marque y elimine el archivo
///     sin tener que liberar anticipadamente la exclusión del descriptor.
pub(crate) fn acquire_verification_lock(lock_path: &Path) -> TemperaResult<File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true).write(true).create_new(true);

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_SHARE_DELETE: u32 = 4;
        opts.share_mode(FILE_SHARE_DELETE);
    }

    let file = opts.open(lock_path).map_err(|e| {
        TemperaError::Conflict(format!("No fue posible crear el bloqueo de verificación temporal: {}", e))
    })?;

    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        let ret = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if ret != 0 {
            let err = std::io::Error::last_os_error();
            return Err(TemperaError::Conflict(format!(
                "Conflicto adquiriendo bloqueo exclusivo de verificación: {}",
                err
            )));
        }
    }

    Ok(file)
}

/// Intenta adquirir el bloqueo exclusivo sobre un `verify.lock` existente sin bloquear.
/// Si retorna `None`, indica que otra verificación activa posee el bloqueo.
pub(crate) fn try_acquire_cleanup_lock(lock_path: &Path) -> Option<File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true).write(true);

    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_SHARE_DELETE: u32 = 4;
        // Solicita lectura/escritura concediendo solo FILE_SHARE_DELETE.
        // Si una verificación activa tiene abierto verify.lock (sin conceder share read/write),
        // CreateFileW falla con ERROR_SHARING_VIOLATION (código 32).
        opts.share_mode(FILE_SHARE_DELETE);
    }

    let file = opts.open(lock_path).ok()?;

    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        let ret = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if ret != 0 {
            // El descriptor está bloqueado activamente por otro proceso
            return None;
        }
    }

    Some(file)
}

/// Guard RAII para garantizar la propiedad exclusiva y limpieza atómica de archivos temporales de verificación
pub struct TempVerificationGuard {
    dir: std::path::PathBuf,
    file: std::path::PathBuf,
    file_handle: Option<File>,
    lock_path: std::path::PathBuf,
    lock_file: Option<File>,
}

impl TempVerificationGuard {
    pub fn new(
        dir: std::path::PathBuf,
        file: std::path::PathBuf,
        file_handle: File,
        lock_path: std::path::PathBuf,
        lock_file: File,
    ) -> Self {
        Self {
            dir,
            file,
            file_handle: Some(file_handle),
            lock_path,
            lock_file: Some(lock_file),
        }
    }

    /// Cierra explícitamente el descriptor del archivo temporal antes de que SQLite intente abrirlo.
    /// Esto es crítico en Windows para evitar violaciones de compartición (sharing violations).
    pub fn close_file_handle(&mut self) {
        self.file_handle.take();
    }

    pub fn dir_path(&self) -> &Path {
        &self.dir
    }

    pub fn file_path(&self) -> &Path {
        &self.file
    }

    pub fn lock_path(&self) -> &Path {
        &self.lock_path
    }

    /// Método para pruebas: libera el descriptor del lockfile simulando una terminación abrupta o liberación de lock
    #[cfg(test)]
    pub fn release_lock_for_test(&mut self) {
        self.lock_file.take();
    }
}

impl Drop for TempVerificationGuard {
    fn drop(&mut self) {
        // 1. Asegurar que el descriptor de archivo temporal esté cerrado antes de eliminarlo
        self.file_handle.take();

        if self.file.exists() {
            let _ = std::fs::remove_file(&self.file);
        }

        // 2. Eliminar el lockfile mientras el descriptor lock_file sigue abierto
        // (En Windows, FILE_SHARE_DELETE permite eliminarlo sin liberar la exclusión previamente)
        if self.lock_path.exists() {
            let _ = std::fs::remove_file(&self.lock_path);
        }

        // 3. Cerrar y liberar el descriptor de bloqueo exclusivo
        self.lock_file.take();

        // 4. Eliminar directorio temporal privado
        if self.dir.exists() {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }
}

/// Limpia directorios temporales de verificación residuales o huérfanos dejados por caídas
/// abruptas previas del proceso (ej. SIGKILL, corte de energía, terminación forzada).
///
/// CRITERIOS DE SEGURIDAD ESTRICTOS:
/// 1. Nunca sigue enlaces simbólicos ni puntos de reanálisis (reparse points).
/// 2. Nunca elimina un directorio temporal activo: comprueba y adquiere el bloqueo exclusivo
///    `verify.lock`. Si el bloqueo está activo, el directorio se preserva incondicionalmente,
///    incluso si su marca de tiempo supera los 15 minutos.
/// 3. Si `verify.lock` no existe (ej. directorios heredados o interrumpidos antes de crear el lock),
///    solo se elimina si su antigüedad supera los 15 minutos.
/// 4. Re-verifica la identidad del directorio antes de su eliminación para impedir carreras de sustitución.
/// 5. La adquisición de bloqueo garantiza exclusión mutua frente a limpiezas concurrentes.
pub fn cleanup_stale_verification_temps() -> TemperaResult<usize> {
    let temp_root = std::env::temp_dir();
    let mut cleaned = 0;
    let now = std::time::SystemTime::now();
    let stale_threshold = std::time::Duration::from_secs(900); // 15 minutos

    let entries = match std::fs::read_dir(&temp_root) {
        Ok(e) => e,
        Err(_) => return Ok(0),
    };

    for entry in entries.flatten() {
        let path = entry.path();

        // 1. Validar metadatos inmediatos sin seguir enlaces
        let sym_meta = match std::fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(_) => continue,
        };

        if sym_meta.file_type().is_symlink() {
            continue; // Rechazar y no seguir symlinks
        }

        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x00000400;
            if (sym_meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                continue; // Rechazar y no seguir reparse points
            }
        }

        if !sym_meta.is_dir() {
            continue;
        }

        let name = match path.file_name().and_then(|n| n.to_str()) {
            Some(n) => n,
            None => continue,
        };

        if !name.starts_with("tempera_backup_verify_") {
            continue;
        }

        #[cfg(unix)]
        let initial_dir_ident = {
            use std::os::unix::fs::MetadataExt;
            (sym_meta.dev(), sym_meta.ino())
        };

        #[cfg(windows)]
        let initial_dir_ident = match windows_security::get_file_identity_by_path(&path) {
            Ok(ident) => ident,
            Err(_) => continue,
        };

        let lock_path = path.join("verify.lock");
        let (should_delete, cleanup_lock_handle) = if lock_path.exists() {
            // Caso con archivo de bloqueo: Intentar adquirir el lock exclusivo sin bloquear
            if let Some(lock_handle) = try_acquire_cleanup_lock(&lock_path) {
                // Lock adquirido con éxito: Se retiene el handle abierto durante la eliminación
                // para impedir cualquier carrera de adquisición por otro proceso
                (true, Some(lock_handle))
            } else {
                // Lock en uso activo: NO eliminar bajo ninguna circunstancia, incluso si > 15 min
                (false, None)
            }
        } else {
            // Caso sin archivo de bloqueo: Solo limpiar si supera el umbral de 15 minutos
            let stale = if let Ok(modified) = sym_meta.modified() {
                if let Ok(age) = now.duration_since(modified) {
                    age > stale_threshold
                } else {
                    false
                }
            } else {
                false
            };
            (stale, None)
        };

        if should_delete {
            // Re-verificar identidad antes de eliminar para prevenir TOCTOU
            if let Ok(current_meta) = std::fs::symlink_metadata(&path) {
                if current_meta.file_type().is_symlink() {
                    drop(cleanup_lock_handle);
                    continue;
                }

                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    if (current_meta.dev(), current_meta.ino()) != initial_dir_ident {
                        drop(cleanup_lock_handle);
                        continue;
                    }
                }

                #[cfg(windows)]
                {
                    match windows_security::get_file_identity_by_path(&path) {
                        Ok(curr_ident) if curr_ident == initial_dir_ident => {}
                        _ => {
                            drop(cleanup_lock_handle);
                            continue;
                        }
                    }
                }

                // En Windows, gracias a FILE_SHARE_DELETE, remove_file puede marcar y eliminar verify.lock
                // mientras cleanup_lock_handle sigue abierto, impidiendo cualquier ventana TOCTOU.
                if lock_path.exists() {
                    let _ = std::fs::remove_file(&lock_path);
                }
                drop(cleanup_lock_handle);

                if std::fs::remove_dir_all(&path).is_ok() {
                    cleaned += 1;
                }
            }
        }
    }

    Ok(cleaned)
}

/// Realiza una copia de seguridad segura y atómica usando la API de Backup de SQLite
pub fn create_sqlite_backup(
    src_conn: &Connection,
    backup_dir: &Path,
    user_id: Option<&str>,
    backup_type: &str,
) -> TemperaResult<String> {
    if !backup_dir.exists() {
        std::fs::create_dir_all(backup_dir)?;
    }

    let timestamp = chrono::Local::now().format("%Y%m%d_%H%M%S");
    let filename = format!("tempera_backup_{}_{}.db", backup_type, timestamp);
    let dest_path = backup_dir.join(&filename);

    log::info!("Iniciando copia de seguridad en {:?}", dest_path);

    // Abrir conexión destino y ejecutar online backup de SQLite
    {
        let mut dest_conn = Connection::open(&dest_path)?;
        let backup = rusqlite::backup::Backup::new(src_conn, &mut dest_conn)?;
        backup.run_to_completion(5, std::time::Duration::from_millis(100), None)?;
    }

    // Calcular tamaño y checksum SHA-256 para verificación de integridad
    let mut file = File::open(&dest_path)?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 8192];
    let mut total_bytes: i64 = 0;

    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        total_bytes += count as i64;
        hasher.update(&buffer[..count]);
    }

    let checksum = format!("{:x}", hasher.finalize());
    let backup_id = format!("bck-{}", Uuid::new_v4());

    // Registrar en tabla correspondiente según la versión del esquema SQLite
    let has_backup_records: bool = src_conn
        .query_row(
            "SELECT COUNT(1) FROM sqlite_master WHERE type = 'table' AND name = 'backup_records'",
            [],
            |r| r.get::<_, i64>(0),
        )
        .map(|c| c > 0)
        .unwrap_or(false);

    if has_backup_records {
        let btype = match backup_type {
            "SNAPSHOT" => "SNAPSHOT",
            "PRE_RESTORATION" => "PRE_RESTORATION",
            _ => "FULL_ONLINE",
        };
        let page_count = (total_bytes / 4096).max(1);
        let now_utc = chrono::Utc::now().to_rfc3339();
        let fallback_user_id = user_id.unwrap_or("usr-admin-001");

        src_conn.execute(
            "INSERT INTO backup_records (id, backup_path, backup_type, sqlite_page_count, checksum_sha256, attachments_count, status, created_by_user_id, created_at_utc)
             VALUES (?1, ?2, ?3, ?4, ?5, 0, 'SUCCESS', ?6, ?7)",
            rusqlite::params![
                &backup_id,
                dest_path.to_string_lossy().to_string(),
                btype,
                page_count,
                &checksum,
                fallback_user_id,
                &now_utc,
            ],
        )?;
    } else {
        src_conn.execute(
            "INSERT INTO backup_history (id, file_path, file_size_bytes, checksum_sha256, backup_type, status, created_by_user_id)
             VALUES (?1, ?2, ?3, ?4, ?5, 'success', ?6)",
            (
                &backup_id,
                dest_path.to_string_lossy().to_string(),
                total_bytes,
                &checksum,
                backup_type,
                user_id,
            ),
        )?;
    }

    // Registrar en auditoría
    let has_audit_logs: bool = src_conn
        .query_row(
            "SELECT COUNT(1) FROM sqlite_master WHERE type = 'table' AND name = 'audit_logs'",
            [],
            |r| r.get::<_, i64>(0),
        )
        .map(|c| c > 0)
        .unwrap_or(false);

    if has_audit_logs {
        let _ = src_conn.execute(
            "INSERT INTO audit_logs (id, user_id, action, entity_type, entity_id, details)
             VALUES (?1, ?2, 'BACKUP_CREATED', 'backup', ?3, ?4)",
            (
                format!("aud-{}", Uuid::new_v4()),
                user_id,
                &backup_id,
                format!("Copia de seguridad completada con éxito. Checksum SHA256: {}", checksum),
            ),
        );
    }

    log::info!("Backup finalizado con éxito: {} ({} bytes)", filename, total_bytes);
    Ok(dest_path.to_string_lossy().to_string())
}

/// Abre el archivo fuente de respaldo con flags nativas por plataforma que impiden
/// seguir enlaces simbólicos o puntos de reanálisis durante la apertura misma.
pub(crate) fn open_backup_source_file(backup_file_path: &Path) -> TemperaResult<File> {
    let mut open_opts = std::fs::OpenOptions::new();
    open_opts.read(true);

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.custom_flags(libc::O_NOFOLLOW);
    }

    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x00200000;
        const FILE_SHARE_READ: u32 = 1;
        const FILE_SHARE_DELETE: u32 = 4;

        open_opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        open_opts.share_mode(FILE_SHARE_READ | FILE_SHARE_DELETE);
    }

    let file = open_opts.open(backup_file_path).map_err(|e| {
        #[cfg(unix)]
        if e.raw_os_error() == Some(libc::ELOOP) {
            return TemperaError::Unauthorized(
                "Uso no autorizado de enlace simbólico como archivo de respaldo".into()
            );
        }
        if e.kind() == std::io::ErrorKind::NotFound {
            TemperaError::NotFound(format!("Archivo de backup no accesible: {:?} ({})", backup_file_path, e))
        } else if e.kind() == std::io::ErrorKind::PermissionDenied {
            TemperaError::Unauthorized(format!("Acceso denegado al abrir archivo de respaldo: {}", e))
        } else {
            TemperaError::NotFound(format!("No fue posible abrir el archivo de respaldo: {}", e))
        }
    })?;

    Ok(file)
}

/// Verifica la integridad de un archivo de backup mediante copia temporal privada y exclusiva,
/// con apertura segura inmune a sustitución de symlinks (O_NOFOLLOW / FILE_FLAG_OPEN_REPARSE_POINT),
/// detección de sustitución de inodo/file_index, verificación de inmutabilidad de doble pasada (two-pass),
/// DACL/permisos restrictivos por plataforma (0o700/0o600 / SDDL protegida) y limpieza RAII garantizada.
pub fn verify_backup_integrity(backup_file_path: &Path) -> TemperaResult<bool> {
    // 0. Limpieza pasiva de directorios temporales huérfanos dejados por cierres abruptos
    let _ = cleanup_stale_verification_temps();

    // 1. Validar metadatos inmediatos antes de procesar (rechazar symlinks y directorios)
    let sym_meta = std::fs::symlink_metadata(backup_file_path).map_err(|e| {
        TemperaError::NotFound(format!("Archivo de backup no accesible: {:?} ({})", backup_file_path, e))
    })?;

    if sym_meta.file_type().is_symlink() {
        return Err(TemperaError::Unauthorized(
            "Uso no autorizado de enlace simbólico como archivo de respaldo".into(),
        ));
    }

    if !sym_meta.is_file() {
        return Err(TemperaError::Validation(
            "El archivo de respaldo no es un archivo regular".into(),
        ));
    }

    // Hook de prueba: inmediatamente antes de abrir el descriptor de origen
    #[cfg(test)]
    test_hooks::trigger_pre_open(backup_file_path);

    // 2. Abrir archivo fuente con flags anti-symlink y bloqueo de compartición a nivel de kernel
    let mut src_file = open_backup_source_file(backup_file_path)?;

    // 3. Inspeccionar metadatos directamente sobre el descriptor abierto (fstat / GetFileInformationByHandle)
    let meta_before = src_file.metadata()?;
    if !meta_before.file_type().is_file() {
        return Err(TemperaError::Validation(
            "El descriptor abierto no corresponde a un archivo regular".into(),
        ));
    }

    #[cfg(windows)]
    if meta_before.file_type().is_symlink() {
        return Err(TemperaError::Unauthorized(
            "Uso no autorizado de punto de reanálisis o enlace simbólico como archivo de respaldo".into(),
        ));
    }

    let expected_len = meta_before.len();
    let modified_before = meta_before.modified().ok();

    #[cfg(unix)]
    let initial_path_ident = {
        use std::os::unix::fs::MetadataExt;
        (meta_before.dev(), meta_before.ino())
    };

    #[cfg(windows)]
    let initial_path_ident = {
        use std::os::windows::io::AsRawHandle;
        windows_security::get_file_identity_from_handle(src_file.as_raw_handle())
            .map_err(|e| TemperaError::System(format!("Error obteniendo identidad inicial del respaldo: {}", e)))?
    };

    // En Unix, aplicar bloqueo consultivo compartido (LOCK_SH) frente a escritores cooperativos
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        unsafe {
            let _ = libc::flock(src_file.as_raw_fd(), libc::LOCK_SH);
        }
    }

    // Hook de prueba: inmediatamente después de abrir el descriptor
    #[cfg(test)]
    test_hooks::trigger_post_open(backup_file_path);

    // 4. Crear directorio temporal privado con permisos restrictivos (0o700 en Unix, DACL protegida atómica en Windows)
    let temp_dir = std::env::temp_dir().join(format!("tempera_backup_verify_{}", Uuid::new_v4()));

    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().mode(0o700).create(&temp_dir)?;
    }

    #[cfg(windows)]
    {
        windows_security::create_dir_with_restrictive_acl(&temp_dir).map_err(|e| {
            TemperaError::Unauthorized(format!("Error creando directorio temporal seguro en Windows: {}", e))
        })?;
    }

    #[cfg(not(any(unix, windows)))]
    {
        std::fs::create_dir(&temp_dir)?;
    }

    // 4.1. Adquirir inmediatamente el lockfile exclusivo de la verificación en curso
    let lock_path = temp_dir.join("verify.lock");
    let lock_file = acquire_verification_lock(&lock_path)?;

    // 5. Crear archivo temporal privado y exclusivo
    let temp_file_path = temp_dir.join(format!("isolated_verify_{}.db", Uuid::new_v4()));
    let mut open_opts = std::fs::OpenOptions::new();
    open_opts.write(true).create_new(true);

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.mode(0o600);
    }

    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_SHARE_READ: u32 = 1;
        const FILE_SHARE_DELETE: u32 = 4;
        open_opts.share_mode(FILE_SHARE_READ | FILE_SHARE_DELETE);
    }

    let temp_file = open_opts.open(&temp_file_path).map_err(|e| {
        TemperaError::Database(rusqlite::Error::ToSqlConversionFailure(Box::new(e)))
    })?;

    // Instanciar guardián RAII que toma posesión de los handles y garantiza exclusión mutua y limpieza atómica
    let mut guard = TempVerificationGuard::new(temp_dir, temp_file_path.clone(), temp_file, lock_path, lock_file);

    // 6. Pasada 1: Copiar bloques y calcular hash SHA-256 en vuelo
    let mut buffer = [0u8; 65536];
    let mut copied_bytes: u64 = 0;
    let mut hasher_pass1 = Sha256::new();

    loop {
        let n = src_file.read(&mut buffer)?;
        if n == 0 {
            break;
        }

        #[cfg(test)]
        test_hooks::trigger_mid_copy(backup_file_path);

        #[cfg(test)]
        if test_hooks::should_simulate_copy_io_error() {
            return Err(TemperaError::Database(rusqlite::Error::ToSqlConversionFailure(
                Box::new(std::io::Error::new(std::io::ErrorKind::Other, "Simulated I/O error during backup verification copy"))
            )));
        }

        if let Some(ref mut handle) = guard.file_handle {
            handle.write_all(&buffer[..n])?;
        }
        hasher_pass1.update(&buffer[..n]);
        copied_bytes += n as u64;
    }

    if let Some(ref mut handle) = guard.file_handle {
        handle.flush()?;
        handle.sync_data()?;
    }

    if copied_bytes != expected_len {
        return Err(TemperaError::Validation(
            "La copia temporal difiere en tamaño del archivo de respaldo origen".into(),
        ));
    }

    let hash_pass1 = hasher_pass1.finalize();

    // 7. Pasada 2: Rebobinar descriptor de origen y verificar inmutabilidad criptográfica
    src_file.seek(std::io::SeekFrom::Start(0))?;

    let mut hasher_pass2 = Sha256::new();
    let mut pass2_bytes: u64 = 0;
    loop {
        let n = src_file.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        hasher_pass2.update(&buffer[..n]);
        pass2_bytes += n as u64;
    }

    if pass2_bytes != expected_len {
        return Err(TemperaError::Conflict(
            "El tamaño del archivo fuente cambió durante la verificación".into(),
        ));
    }

    let hash_pass2 = hasher_pass2.finalize();
    if hash_pass1 != hash_pass2 {
        return Err(TemperaError::Conflict(
            "Discrepancia en verificación criptográfica (Two-Pass SHA-256): el contenido copiado difiere de la segunda lectura del origen; archivo modificado concurrentemente".into(),
        ));
    }

    // 8. Re-validación de metadatos en descriptor de origen
    let meta_after = src_file.metadata()?;
    if meta_after.len() != expected_len || meta_after.modified().ok() != modified_before {
        return Err(TemperaError::Conflict(
            "El archivo fuente de respaldo fue modificado concurrentemente durante la verificación".into(),
        ));
    }

    // 9. Re-validación de identidad del archivo en la ruta de disco (detección de sustitución de inodo/file_index)
    // 9.1. Comprobar que la entrada en disco no sea un symlink ni reparse point
    let current_sym_meta = std::fs::symlink_metadata(backup_file_path).map_err(|e| {
        TemperaError::Conflict(format!("El archivo fuente en disco fue eliminado o sustituido: {}", e))
    })?;

    if current_sym_meta.file_type().is_symlink() {
        return Err(TemperaError::Conflict(
            "El archivo en la ruta original fue sustituido por un enlace simbólico durante la verificación".into(),
        ));
    }

    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x00000400;
        if (current_sym_meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(TemperaError::Conflict(
                "El archivo en la ruta original fue sustituido por un punto de reanálisis durante la verificación".into(),
            ));
        }
    }

    if !current_sym_meta.is_file() {
        return Err(TemperaError::Conflict(
            "El archivo en la ruta original ya no es un archivo regular".into(),
        ));
    }

    // 9.2. Apertura independiente y segura para comprobar la identidad real del descriptor en disco
    let recheck_file = open_backup_source_file(backup_file_path).map_err(|e| {
        TemperaError::Conflict(format!("Error re-abriendo el archivo fuente para comprobación de identidad: {}", e))
    })?;

    let recheck_meta = recheck_file.metadata().map_err(|e| {
        TemperaError::Conflict(format!("Error leyendo metadatos del descriptor re-abierto: {}", e))
    })?;

    if !recheck_meta.file_type().is_file() {
        return Err(TemperaError::Conflict(
            "El descriptor re-abierto no corresponde a un archivo regular".into(),
        ));
    }

    #[cfg(windows)]
    if recheck_meta.file_type().is_symlink() {
        return Err(TemperaError::Conflict(
            "El descriptor re-abierto corresponde a un enlace simbólico o punto de reanálisis".into(),
        ));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let recheck_ident = (recheck_meta.dev(), recheck_meta.ino());
        if recheck_ident != initial_path_ident {
            return Err(TemperaError::Conflict(
                "El archivo en la ruta original fue sustituido en disco durante la verificación".into(),
            ));
        }
    }

    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        let recheck_ident = windows_security::get_file_identity_from_handle(recheck_file.as_raw_handle())
            .map_err(|e| TemperaError::System(format!("Error obteniendo identidad en recheck del respaldo: {}", e)))?;
        if recheck_ident != initial_path_ident {
            return Err(TemperaError::Conflict(
                "El archivo en la ruta original fue sustituido en disco durante la verificación".into(),
            ));
        }
    }

    drop(recheck_file);

    // 10. Cerrar descriptores de escritura y origen antes de abrir SQLite
    guard.close_file_handle();
    drop(src_file);

    // 11. Abrir SQLite EXCLUSIVAMENTE sobre la copia temporal privada aislada
    let flags = rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_URI;
    let conn = Connection::open_with_flags(&temp_file_path, flags)?;

    let integrity_result: String = conn.query_row("PRAGMA integrity_check", [], |row| row.get(0))?;

    drop(conn);
    // guard se destruye aquí o en caso de error previo, eliminando archivo y directorio temporal

    Ok(integrity_result == "ok")
}

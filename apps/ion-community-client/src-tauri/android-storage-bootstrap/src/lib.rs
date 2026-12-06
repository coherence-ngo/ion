#![deny(unsafe_code)]

//! Process-local bootstrap for Rust-owned Android custody storage.
//!
//! Kotlin supplies only the trusted activity object. Rust calls the Android
//! APIs, canonicalizes and validates the existing app-private no-backup
//! directory, and retains that exact root for the process lifetime. No path or
//! custody filename crosses Tauri mobile-plugin JSON.

use std::{
    fmt, fs,
    hint::black_box,
    path::{Path, PathBuf},
    sync::OnceLock,
};

use jni::{
    JNIEnv,
    objects::{JObject, JString},
    sys::{JNI_FALSE, JNI_TRUE, jboolean},
};

static NO_BACKUP_FILES_DIR: OnceLock<PathBuf> = OnceLock::new();

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StorageBootstrapError {
    NotInitialized,
    PlatformLookupFailed,
    NullApplicationContext,
    NullNoBackupDirectory,
    NullCanonicalPath,
    EmptyPath,
    PathIsNotAbsolute,
    DirectoryDoesNotExist,
    PathIsNotDirectory,
    PathIsNotCanonical,
    AlreadyInitializedWithDifferentDirectory,
}

impl fmt::Display for StorageBootstrapError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::NotInitialized => "Android no-backup storage is not initialized",
            Self::PlatformLookupFailed => "Android no-backup storage lookup failed",
            Self::NullApplicationContext => "Android application context is unavailable",
            Self::NullNoBackupDirectory => "Android no-backup directory is unavailable",
            Self::NullCanonicalPath => "Android no-backup canonical path is unavailable",
            Self::EmptyPath => "Android no-backup path is empty",
            Self::PathIsNotAbsolute => "Android no-backup path is not absolute",
            Self::DirectoryDoesNotExist => "Android no-backup directory does not exist",
            Self::PathIsNotDirectory => "Android no-backup path is not a directory",
            Self::PathIsNotCanonical => "Android no-backup path is not canonical",
            Self::AlreadyInitializedWithDifferentDirectory => {
                "Android no-backup storage changed during this process"
            }
        })
    }
}

impl std::error::Error for StorageBootstrapError {}

impl From<jni::errors::Error> for StorageBootstrapError {
    fn from(_: jni::errors::Error) -> Self {
        Self::PlatformLookupFailed
    }
}

/// Returns the exact canonical app-private no-backup directory established at
/// Android plugin initialization. Rust callers alone choose every child name.
pub fn no_backup_files_dir() -> Result<&'static Path, StorageBootstrapError> {
    directory_from(&NO_BACKUP_FILES_DIR)
}

/// Retains the single JNI bootstrap symbol in the final Android native image.
pub fn ensure_linked() {
    black_box(
        jni_export::Java_org_ionprotocol_community_1client_AndroidStorageBootstrap_initializeNoBackupRoot
            as *const (),
    );
}

fn directory_from(storage: &OnceLock<PathBuf>) -> Result<&Path, StorageBootstrapError> {
    storage
        .get()
        .map(PathBuf::as_path)
        .ok_or(StorageBootstrapError::NotInitialized)
}

fn store_directory(
    storage: &OnceLock<PathBuf>,
    directory: PathBuf,
) -> Result<(), StorageBootstrapError> {
    if let Some(existing) = storage.get() {
        return if existing == &directory {
            Ok(())
        } else {
            Err(StorageBootstrapError::AlreadyInitializedWithDifferentDirectory)
        };
    }

    match storage.set(directory) {
        Ok(()) => Ok(()),
        Err(candidate) => {
            if storage.get() == Some(&candidate) {
                Ok(())
            } else {
                Err(StorageBootstrapError::AlreadyInitializedWithDifferentDirectory)
            }
        }
    }
}

fn validate_canonical_existing_directory(
    directory: PathBuf,
) -> Result<PathBuf, StorageBootstrapError> {
    if directory.as_os_str().is_empty() {
        return Err(StorageBootstrapError::EmptyPath);
    }
    if !directory.is_absolute() {
        return Err(StorageBootstrapError::PathIsNotAbsolute);
    }

    let metadata =
        fs::metadata(&directory).map_err(|_| StorageBootstrapError::DirectoryDoesNotExist)?;
    if !metadata.is_dir() {
        return Err(StorageBootstrapError::PathIsNotDirectory);
    }

    let canonical =
        fs::canonicalize(&directory).map_err(|_| StorageBootstrapError::DirectoryDoesNotExist)?;
    if canonical != directory {
        return Err(StorageBootstrapError::PathIsNotCanonical);
    }
    Ok(directory)
}

fn initialize_from_activity(
    env: &mut JNIEnv<'_>,
    activity: &JObject<'_>,
) -> Result<(), StorageBootstrapError> {
    let application_context = env
        .call_method(
            activity,
            "getApplicationContext",
            "()Landroid/content/Context;",
            &[],
        )?
        .l()?;
    if application_context.is_null() {
        return Err(StorageBootstrapError::NullApplicationContext);
    }

    let no_backup_directory = env
        .call_method(
            &application_context,
            "getNoBackupFilesDir",
            "()Ljava/io/File;",
            &[],
        )?
        .l()?;
    if no_backup_directory.is_null() {
        return Err(StorageBootstrapError::NullNoBackupDirectory);
    }

    let canonical_path = env
        .call_method(
            &no_backup_directory,
            "getCanonicalPath",
            "()Ljava/lang/String;",
            &[],
        )?
        .l()?;
    if canonical_path.is_null() {
        return Err(StorageBootstrapError::NullCanonicalPath);
    }
    let canonical_path = JString::from(canonical_path);
    let canonical_path: String = env.get_string(&canonical_path)?.into();
    let directory = validate_canonical_existing_directory(PathBuf::from(canonical_path))?;
    store_directory(&NO_BACKUP_FILES_DIR, directory)
}

fn clear_pending_exception(env: &JNIEnv<'_>) {
    if env.exception_check().unwrap_or(false) {
        let _ = env.exception_clear();
    }
}

// The only unsafe allowance is Rust 2024's linker-visibility attribute. Every
// JNI operation inside the export uses jni's checked safe API.
#[allow(unsafe_code)]
mod jni_export {
    use std::panic::{AssertUnwindSafe, catch_unwind};

    use super::*;

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_org_ionprotocol_community_1client_AndroidStorageBootstrap_initializeNoBackupRoot<
        'local,
    >(
        mut env: JNIEnv<'local>,
        _this: JObject<'local>,
        activity: JObject<'local>,
    ) -> jboolean {
        match catch_unwind(AssertUnwindSafe(|| {
            initialize_from_activity(&mut env, &activity)
        })) {
            Ok(Ok(())) => JNI_TRUE,
            Ok(Err(_)) | Err(_) => {
                clear_pending_exception(&env);
                JNI_FALSE
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_existing_directory_is_accepted() {
        let directory = fs::canonicalize(std::env::current_dir().expect("current directory"))
            .expect("canonical current directory");
        assert_eq!(
            validate_canonical_existing_directory(directory.clone()),
            Ok(directory)
        );
    }

    #[test]
    fn relative_directory_is_rejected_before_lookup() {
        assert_eq!(
            validate_canonical_existing_directory(PathBuf::from("relative/no-backup")),
            Err(StorageBootstrapError::PathIsNotAbsolute)
        );
    }

    #[test]
    fn process_root_is_idempotent_but_cannot_change() {
        let storage = OnceLock::new();
        let first = PathBuf::from("/private/ion-no-backup");
        let different = PathBuf::from("/private/other-no-backup");

        assert_eq!(
            directory_from(&storage),
            Err(StorageBootstrapError::NotInitialized)
        );
        assert_eq!(store_directory(&storage, first.clone()), Ok(()));
        assert_eq!(store_directory(&storage, first.clone()), Ok(()));
        assert_eq!(directory_from(&storage), Ok(first.as_path()));
        assert_eq!(
            store_directory(&storage, different),
            Err(StorageBootstrapError::AlreadyInitializedWithDifferentDirectory)
        );
    }

    #[test]
    fn single_safe_jni_export_and_non_json_kotlin_seam_are_source_locked() {
        let source = include_str!("lib.rs");
        assert_eq!(
            source
                .lines()
                .filter(|line| line.trim() == "#[unsafe(no_mangle)]")
                .count(),
            1
        );
        assert_eq!(
            source
                .lines()
                .filter(|line| {
                    line.trim_start().starts_with(concat!(
                        "pub extern \"system\" fn Java_org_ionprotocol_community_1client_",
                        "AndroidStorageBootstrap_initializeNoBackupRoot"
                    ))
                })
                .count(),
            1
        );
        assert!(!source.contains(concat!("unsafe", " {")));
        assert!(!source.contains(concat!("unsafe", " fn")));
        for method in [
            concat!("\"getApplication", "Context\""),
            concat!("\"getNoBackupFiles", "Dir\""),
            concat!("\"getCanonical", "Path\""),
        ] {
            assert_eq!(source.matches(method).count(), 1);
        }
        for forbidden_method in [
            concat!("getCanonical", "File"),
            concat!("\"ex", "ists\""),
            concat!("\"isDirec", "tory\""),
            concat!("\"getP", "ath\""),
        ] {
            assert!(!source.contains(forbidden_method));
        }

        let kotlin = include_str!(
            "../../gen/android/app/src/main/java/org/ionprotocol/community_client/AndroidStorageBootstrap.kt"
        );
        assert_eq!(
            kotlin
                .matches("external fun initializeNoBackupRoot")
                .count(),
            1
        );
        assert!(
            kotlin.contains(
                "private external fun initializeNoBackupRoot(activity: Activity): Boolean"
            )
        );
        for forbidden in [
            "@Command",
            "Invoke",
            "JSObject",
            "JSONObject",
            "android.util.Log",
        ] {
            assert!(!kotlin.contains(forbidden));
        }

        let plugin = include_str!(
            "../../gen/android/app/src/main/java/org/ionprotocol/community_client/VaultCredentialPlugin.kt"
        );
        assert!(plugin.contains(
            "private var recoveryRequired = !AndroidStorageBootstrap.initialize(activity)"
        ));

        let rules = include_str!("../../gen/android/app/proguard-rules.pro");
        assert!(rules.contains(
            "-keep class org.ionprotocol.community_client.AndroidStorageBootstrap { *; }"
        ));

        let shell = include_str!("../../src/lib.rs");
        let retain = "ion_android_storage_bootstrap::ensure_linked();";
        assert_eq!(shell.matches(retain).count(), 1);
        assert!(
            shell.find(retain).expect("storage bootstrap retention")
                < shell
                    .find("let mobile_builder = tauri::Builder::default();")
                    .expect("mobile plugin construction")
        );
    }
}

use std::{
    collections::HashSet,
    fs::{self, Metadata, OpenOptions},
    io::{Read, Seek, SeekFrom},
    path::{Path, PathBuf},
};

#[cfg(unix)]
use std::os::unix::{fs::MetadataExt, fs::OpenOptionsExt};

use crate::{
    error::{AdapterError, Result},
    request::{InputObject, RoleRunRequest},
};

pub(crate) const MAXIMUM_SEALED_REQUEST_BYTES: u64 = 67_108_864;

#[derive(Clone, Debug, Eq, PartialEq)]
struct FileIdentity {
    length: u64,
    #[cfg(unix)]
    device: u64,
    #[cfg(unix)]
    inode: u64,
    #[cfg(unix)]
    modified_seconds: i64,
    #[cfg(unix)]
    modified_nanoseconds: i64,
}

impl FileIdentity {
    fn from_metadata(metadata: &Metadata) -> Self {
        Self {
            length: metadata.len(),
            #[cfg(unix)]
            device: metadata.dev(),
            #[cfg(unix)]
            inode: metadata.ino(),
            #[cfg(unix)]
            modified_seconds: metadata.mtime(),
            #[cfg(unix)]
            modified_nanoseconds: metadata.mtime_nsec(),
        }
    }
}

pub(crate) fn read_sealed_request(path: &Path) -> Result<Vec<u8>> {
    #[cfg(not(unix))]
    return Err(AdapterError::new(
        "sealed request custody: this development adapter fails closed outside Unix",
    ));

    #[cfg(unix)]
    {
        validate_absolute_component_chain(path, "sealed request custody")?;
        read_regular_file(
            path,
            None,
            MAXIMUM_SEALED_REQUEST_BYTES,
            "sealed request custody",
        )
    }
}

pub(crate) struct SealedRunRoot {
    root: PathBuf,
    objects: PathBuf,
    root_identity: FileIdentity,
    objects_identity: FileIdentity,
}

impl SealedRunRoot {
    pub(crate) fn prepare(path: &Path) -> Result<Self> {
        #[cfg(not(unix))]
        return Err(AdapterError::new(
            "run-root custody: this development adapter fails closed outside Unix",
        ));

        #[cfg(unix)]
        {
            validate_absolute_component_chain(path, "run-root custody")?;
            let root_metadata = fs::symlink_metadata(path)
                .map_err(|error| AdapterError::context("run-root custody", error))?;
            if root_metadata.file_type().is_symlink() || !root_metadata.is_dir() {
                return Err(AdapterError::new(
                    "run-root custody: root must be a non-symlink directory",
                ));
            }
            let root = fs::canonicalize(path)
                .map_err(|error| AdapterError::context("run-root canonicalization", error))?;
            if root != path {
                return Err(AdapterError::new(
                    "run-root custody: path is not its absolute canonical spelling",
                ));
            }
            let root_metadata = fs::metadata(&root)
                .map_err(|error| AdapterError::context("run-root identity", error))?;
            let objects = root.join("objects");
            let objects_metadata = fs::symlink_metadata(&objects)
                .map_err(|error| AdapterError::context("objects custody", error))?;
            if objects_metadata.file_type().is_symlink() || !objects_metadata.is_dir() {
                return Err(AdapterError::new(
                    "objects custody: objects must be a non-symlink directory",
                ));
            }
            let canonical_objects = fs::canonicalize(&objects)
                .map_err(|error| AdapterError::context("objects canonicalization", error))?;
            if canonical_objects.parent() != Some(root.as_path()) {
                return Err(AdapterError::new(
                    "objects custody: objects directory escaped the run root",
                ));
            }
            let canonical_objects_metadata = fs::metadata(&canonical_objects)
                .map_err(|error| AdapterError::context("objects identity", error))?;
            Ok(Self {
                root,
                objects: canonical_objects,
                root_identity: FileIdentity::from_metadata(&root_metadata),
                objects_identity: FileIdentity::from_metadata(&canonical_objects_metadata),
            })
        }
    }

    pub(crate) fn validate_membership(&self, request: &RoleRunRequest) -> Result<()> {
        self.recheck_directories()?;
        let mut root_entries = fs::read_dir(&self.root)
            .map_err(|error| AdapterError::context("run-root enumeration", error))?;
        let Some(entry) = root_entries
            .next()
            .transpose()
            .map_err(|error| AdapterError::context("run-root enumeration", error))?
        else {
            return Err(AdapterError::new(
                "run-root custody: isolated root lacks objects directory",
            ));
        };
        if entry.file_name() != "objects"
            || entry
                .file_type()
                .map_err(|error| AdapterError::context("run-root entry type", error))?
                .is_symlink()
            || !entry
                .file_type()
                .map_err(|error| AdapterError::context("run-root entry type", error))?
                .is_dir()
            || root_entries.next().is_some()
        {
            return Err(AdapterError::new(
                "run-root custody: isolated root must contain only objects",
            ));
        }

        let expected: HashSet<String> = request
            .cases
            .iter()
            .flat_map(|case| &case.input_objects)
            .map(|input| format!("{}.bin", input.transport_object_key))
            .collect();
        let mut observed = HashSet::with_capacity(expected.len());
        for entry in fs::read_dir(&self.objects)
            .map_err(|error| AdapterError::context("objects enumeration", error))?
        {
            let entry =
                entry.map_err(|error| AdapterError::context("objects enumeration", error))?;
            if observed.len() >= expected.len() {
                return Err(AdapterError::new(
                    "objects custody: opaque object membership has extra entries",
                ));
            }
            let name = entry
                .file_name()
                .into_string()
                .map_err(|_| AdapterError::new("objects custody: non-UTF-8 entry is forbidden"))?;
            let file_type = entry
                .file_type()
                .map_err(|error| AdapterError::context("objects entry type", error))?;
            if !expected.contains(&name) || file_type.is_symlink() || !file_type.is_file() {
                return Err(AdapterError::new(
                    "objects custody: entry is unmapped or not a regular file",
                ));
            }
            if !observed.insert(name) {
                return Err(AdapterError::new(
                    "objects custody: duplicate directory entry",
                ));
            }
        }
        if observed != expected {
            return Err(AdapterError::new(
                "objects custody: opaque object membership is incomplete",
            ));
        }
        self.recheck_directories()
    }

    pub(crate) fn read_input(&self, descriptor: &InputObject) -> Result<Vec<u8>> {
        self.recheck_directories()?;
        let expected_path = format!("objects/{}.bin", descriptor.transport_object_key);
        if descriptor.transport_path != expected_path {
            return Err(AdapterError::new(
                "input custody: transport path does not bind its opaque key",
            ));
        }
        let leaf = format!("{}.bin", descriptor.transport_object_key);
        let target = self.objects.join(leaf);
        let bytes = read_regular_file(
            &target,
            Some(descriptor.byte_length),
            descriptor.byte_length,
            "input custody",
        )?;
        self.recheck_directories()?;
        Ok(bytes)
    }

    fn recheck_directories(&self) -> Result<()> {
        let root_metadata = fs::symlink_metadata(&self.root)
            .map_err(|error| AdapterError::context("run-root recheck", error))?;
        let objects_metadata = fs::symlink_metadata(&self.objects)
            .map_err(|error| AdapterError::context("objects recheck", error))?;
        if root_metadata.file_type().is_symlink()
            || !root_metadata.is_dir()
            || objects_metadata.file_type().is_symlink()
            || !objects_metadata.is_dir()
            || FileIdentity::from_metadata(&root_metadata) != self.root_identity
            || FileIdentity::from_metadata(&objects_metadata) != self.objects_identity
        {
            return Err(AdapterError::new(
                "run-root custody: directory identity changed during execution",
            ));
        }
        Ok(())
    }
}

fn validate_absolute_component_chain(path: &Path, label: &str) -> Result<()> {
    if !path.is_absolute() {
        return Err(AdapterError::new(format!("{label}: path must be absolute")));
    }
    let canonical = fs::canonicalize(path)
        .map_err(|error| AdapterError::context(&format!("{label}: canonicalization"), error))?;
    if canonical != path {
        return Err(AdapterError::new(format!(
            "{label}: path is not its absolute canonical spelling"
        )));
    }

    let mut walked = PathBuf::new();
    for component in path.components() {
        match component {
            std::path::Component::Prefix(prefix) => walked.push(prefix.as_os_str()),
            std::path::Component::RootDir => walked.push(component.as_os_str()),
            std::path::Component::Normal(segment) => {
                walked.push(segment);
                let metadata = fs::symlink_metadata(&walked)
                    .map_err(|error| AdapterError::context(label, error))?;
                if metadata.file_type().is_symlink() {
                    return Err(AdapterError::new(format!(
                        "{label}: symlink path component is forbidden"
                    )));
                }
            }
            std::path::Component::CurDir | std::path::Component::ParentDir => {
                return Err(AdapterError::new(format!(
                    "{label}: dot path components are forbidden"
                )));
            }
        }
    }
    Ok(())
}

fn read_regular_file(
    path: &Path,
    expected_length: Option<u64>,
    maximum_length: u64,
    label: &str,
) -> Result<Vec<u8>> {
    let path_metadata =
        fs::symlink_metadata(path).map_err(|error| AdapterError::context(label, error))?;
    if path_metadata.file_type().is_symlink() || !path_metadata.is_file() {
        return Err(AdapterError::new(format!(
            "{label}: target must be a non-symlink regular file"
        )));
    }
    if path_metadata.len() > maximum_length {
        return Err(AdapterError::new(format!(
            "{label}: target exceeds the read bound"
        )));
    }
    if expected_length.is_some_and(|expected| expected != path_metadata.len()) {
        return Err(AdapterError::new(format!(
            "{label}: stat length differs from the sealed descriptor"
        )));
    }

    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let mut file = options
        .open(path)
        .map_err(|error| AdapterError::context(label, error))?;
    let opened_metadata = file
        .metadata()
        .map_err(|error| AdapterError::context(label, error))?;
    if !opened_metadata.is_file()
        || FileIdentity::from_metadata(&opened_metadata)
            != FileIdentity::from_metadata(&path_metadata)
    {
        return Err(AdapterError::new(format!(
            "{label}: opened file identity differs from the inspected target"
        )));
    }

    let length = usize::try_from(opened_metadata.len())
        .map_err(|_| AdapterError::new(format!("{label}: length is not addressable")))?;
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(length)
        .map_err(|_| AdapterError::new(format!("{label}: bounded allocation failed")))?;
    bytes.resize(length, 0);
    file.read_exact(&mut bytes)
        .map_err(|error| AdapterError::context(label, error))?;
    let position = u64::try_from(length)
        .map_err(|_| AdapterError::new(format!("{label}: read length overflowed")))?;
    file.seek(SeekFrom::Start(position))
        .map_err(|error| AdapterError::context(label, error))?;
    let mut trailing = [0_u8; 1];
    if file
        .read(&mut trailing)
        .map_err(|error| AdapterError::context(label, error))?
        != 0
    {
        return Err(AdapterError::new(format!(
            "{label}: target grew while being read"
        )));
    }
    let final_metadata = file
        .metadata()
        .map_err(|error| AdapterError::context(label, error))?;
    if FileIdentity::from_metadata(&final_metadata) != FileIdentity::from_metadata(&opened_metadata)
    {
        return Err(AdapterError::new(format!(
            "{label}: target identity changed while being read"
        )));
    }
    Ok(bytes)
}

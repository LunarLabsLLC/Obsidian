use std::ffi::OsStr;
use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;

use ::windows::Win32::Foundation::{ERROR_ALREADY_EXISTS, HANDLE, HLOCAL, LocalFree};
use ::windows::Win32::Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT, SetSecurityInfo};
use ::windows::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACE_FLAGS, ACL, ACL_REVISION, AddAccessAllowedAceEx, CONTAINER_INHERIT_ACE,
    DACL_SECURITY_INFORMATION, EqualSid, GetTokenInformation, InitializeAcl,
    InitializeSecurityDescriptor, OBJECT_INHERIT_ACE, OWNER_SECURITY_INFORMATION,
    PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SE_DACL_PROTECTED,
    SECURITY_ATTRIBUTES, SECURITY_DESCRIPTOR, SECURITY_MAX_SID_SIZE, SetSecurityDescriptorControl,
    SetSecurityDescriptorDacl, TOKEN_OWNER, TOKEN_QUERY, TOKEN_USER, TokenOwner, TokenUser,
};
use ::windows::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CreateDirectoryW, FILE_ALL_ACCESS, FILE_ATTRIBUTE_DIRECTORY,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    GetFileInformationByHandle, GetVolumeInformationByHandleW, WRITE_DAC,
};
use ::windows::Win32::System::SystemServices::{
    FILE_PERSISTENT_ACLS, SECURITY_DESCRIPTOR_REVISION,
};
use ::windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use ::windows::core::PCWSTR;

const ACL_WORDS: usize =
    (size_of::<ACL>() + size_of::<ACCESS_ALLOWED_ACE>() + SECURITY_MAX_SID_SIZE as usize)
        .div_ceil(size_of::<u32>());

const DIRECTORY_INHERIT_FLAGS: ACE_FLAGS =
    ACE_FLAGS(OBJECT_INHERIT_ACE.0 | CONTAINER_INHERIT_ACE.0);

#[repr(C)]
#[derive(Default)]
struct TokenUserBuffer {
    user: TOKEN_USER,
    sid: [u32; SECURITY_MAX_SID_SIZE as usize / size_of::<u32>()],
}

impl TokenUserBuffer {
    fn query(&mut self) -> ::windows::core::Result<()> {
        query_token(
            TokenUser,
            std::ptr::from_mut(self).cast(),
            size_of::<Self>() as u32,
        )
    }
}

#[repr(C)]
#[derive(Default)]
struct TokenOwnerBuffer {
    owner: TOKEN_OWNER,
    sid: [u32; SECURITY_MAX_SID_SIZE as usize / size_of::<u32>()],
}

impl TokenOwnerBuffer {
    fn query(&mut self) -> ::windows::core::Result<()> {
        query_token(
            TokenOwner,
            std::ptr::from_mut(self).cast(),
            size_of::<Self>() as u32,
        )
    }
}

fn query_token(
    class: ::windows::Win32::Security::TOKEN_INFORMATION_CLASS,
    buffer: *mut std::ffi::c_void,
    len: u32,
) -> ::windows::core::Result<()> {
    let mut token = HANDLE::default();
    let mut written = 0;
    unsafe {
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token)?;
        let token = OwnedHandle::from_raw_handle(token.0);
        GetTokenInformation(
            HANDLE(token.as_raw_handle()),
            class,
            Some(buffer),
            len,
            &mut written,
        )
    }
}

struct LocalSecurityDescriptor(PSECURITY_DESCRIPTOR);

impl Drop for LocalSecurityDescriptor {
    fn drop(&mut self) {
        if !self.0.0.is_null() {
            unsafe {
                let _ = LocalFree(Some(HLOCAL(self.0.0)));
            }
        }
    }
}

struct CurrentUserAcl {
    buffer: [u32; ACL_WORDS],
}

impl CurrentUserAcl {
    fn new(flags: ACE_FLAGS) -> io::Result<Self> {
        let mut user = TokenUserBuffer::default();
        user.query()?;
        let mut buffer = [0u32; ACL_WORDS];
        let acl = buffer.as_mut_ptr().cast::<ACL>();
        unsafe {
            InitializeAcl(acl, size_of::<[u32; ACL_WORDS]>() as u32, ACL_REVISION)?;
            AddAccessAllowedAceEx(
                acl,
                ACL_REVISION,
                flags,
                FILE_ALL_ACCESS.0,
                user.user.User.Sid,
            )?;
        }
        Ok(Self { buffer })
    }

    fn as_ptr(&self) -> *const ACL {
        self.buffer.as_ptr().cast::<ACL>()
    }
}

fn apply_dacl(handle: HANDLE, acl: &CurrentUserAcl) -> io::Result<()> {
    unsafe {
        SetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            None,
            None,
            Some(acl.as_ptr()),
            None,
        )
        .ok()?;
    }
    Ok(())
}

fn open_dir(path: &Path, access: u32) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .access_mode(access)
        .share_mode(FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0 | FILE_SHARE_DELETE.0)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0 | FILE_FLAG_OPEN_REPARSE_POINT.0)
        .open(path)
}

fn verify_dir_handle(handle: HANDLE) -> io::Result<()> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    unsafe { GetFileInformationByHandle(handle, &mut info) }?;
    if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "linked data directory",
        ));
    }
    if info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY.0 == 0 {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "data directory path is not a directory",
        ));
    }
    let mut volume_flags = 0;
    unsafe {
        GetVolumeInformationByHandleW(handle, None, None, None, Some(&mut volume_flags), None)
    }?;
    if volume_flags & FILE_PERSISTENT_ACLS == 0 {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "the data directory volume does not enforce file ACLs",
        ));
    }
    let mut user = TokenUserBuffer::default();
    user.query()?;
    let mut token_owner = TokenOwnerBuffer::default();
    token_owner.query()?;
    let mut owner = PSID::default();
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    unsafe {
        GetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            Some(&mut owner),
            None,
            None,
            None,
            Some(&mut descriptor),
        )
        .ok()?;
    }
    let _descriptor = LocalSecurityDescriptor(descriptor);
    let owned = unsafe {
        EqualSid(owner, user.user.User.Sid).is_ok()
            || EqualSid(owner, token_owner.owner.Owner).is_ok()
    };
    if !owned {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "data directory is not owned by the current user",
        ));
    }
    Ok(())
}

fn create_dir_with_acl(path: &Path, acl: &CurrentUserAcl) -> io::Result<bool> {
    let mut wide: Vec<u16> = OsStr::new(path).encode_wide().collect();
    if wide.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path contains a nul byte",
        ));
    }
    wide.push(0);

    let mut descriptor = SECURITY_DESCRIPTOR::default();
    let sd = PSECURITY_DESCRIPTOR(std::ptr::from_mut(&mut descriptor).cast());
    unsafe {
        InitializeSecurityDescriptor(sd, SECURITY_DESCRIPTOR_REVISION)?;
        SetSecurityDescriptorDacl(sd, true, Some(acl.as_ptr()), false)?;
        SetSecurityDescriptorControl(sd, SE_DACL_PROTECTED, SE_DACL_PROTECTED)?;
    }
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.0,
        bInheritHandle: false.into(),
    };
    match unsafe { CreateDirectoryW(PCWSTR(wide.as_ptr()), Some(&attributes)) } {
        Ok(()) => Ok(true),
        Err(error) if error.code() == ERROR_ALREADY_EXISTS.to_hresult() => Ok(false),
        Err(error) => Err(error.into()),
    }
}

fn restrict_dir_with_acl(path: &Path, acl: &CurrentUserAcl) -> io::Result<()> {
    let dir = open_dir(path, FILE_GENERIC_READ.0 | WRITE_DAC.0)?;
    let handle = HANDLE(dir.as_raw_handle());
    verify_dir_handle(handle)?;
    apply_dacl(handle, acl)
}

pub fn create_private(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .access_mode(FILE_GENERIC_READ.0 | FILE_GENERIC_WRITE.0 | WRITE_DAC.0)
        .share_mode(0)
        .open(path)?;
    if let Err(error) = restrict_to_current_user(&file) {
        drop(file);
        let _ = std::fs::remove_file(path);
        return Err(error);
    }
    Ok(file)
}

pub fn create_private_dir(path: &Path) -> io::Result<()> {
    let acl = CurrentUserAcl::new(DIRECTORY_INHERIT_FLAGS)?;
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        std::fs::create_dir_all(parent)?;
    }
    if create_dir_with_acl(path, &acl)? {
        let verified = open_dir(path, FILE_GENERIC_READ.0)
            .and_then(|dir| verify_dir_handle(HANDLE(dir.as_raw_handle())));
        if let Err(error) = verified {
            let _ = std::fs::remove_dir(path);
            return Err(error);
        }
        return Ok(());
    }
    restrict_dir_with_acl(path, &acl)
}

pub fn restrict_private_dir(path: &Path) -> io::Result<()> {
    let acl = CurrentUserAcl::new(DIRECTORY_INHERIT_FLAGS)?;
    restrict_dir_with_acl(path, &acl)
}

pub(crate) fn restrict_to_current_user(file: &File) -> io::Result<()> {
    let acl = CurrentUserAcl::new(ACE_FLAGS(0))?;
    apply_dacl(HANDLE(file.as_raw_handle()), &acl)
}

#[cfg(any(test, feature = "testing"))]
fn assert_single_current_user_ace(handle: HANDLE, protected: bool, expected_flags: u8) {
    use ::windows::Win32::Security::{ACE_HEADER, GetAce, GetSecurityDescriptorControl};
    use ::windows::Win32::System::SystemServices::ACCESS_ALLOWED_ACE_TYPE;

    let mut user = TokenUserBuffer::default();
    user.query().unwrap();
    let mut acl = std::ptr::null_mut();
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    let mut control = 0;
    let mut revision = 0;
    let mut ace = std::ptr::null_mut();
    unsafe {
        GetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            None,
            None,
            Some(&mut acl),
            None,
            Some(&mut descriptor),
        )
        .ok()
        .unwrap();
        let _descriptor = LocalSecurityDescriptor(descriptor);
        GetSecurityDescriptorControl(descriptor, &mut control, &mut revision).unwrap();
        if protected {
            assert_ne!(control & SE_DACL_PROTECTED.0, 0);
        } else {
            assert_eq!(control & SE_DACL_PROTECTED.0, 0);
        }
        assert!(!acl.is_null());
        assert_eq!((*acl).AceCount, 1);
        GetAce(acl, 0, &mut ace).unwrap();
        let header = &*ace.cast::<ACE_HEADER>();
        assert_eq!(u32::from(header.AceType), ACCESS_ALLOWED_ACE_TYPE);
        assert_eq!(header.AceFlags, expected_flags);
        let ace = ace.cast::<ACCESS_ALLOWED_ACE>();
        assert_eq!((*ace).Mask, FILE_ALL_ACCESS.0);
        let sid = PSID(std::ptr::addr_of_mut!((*ace).SidStart).cast());
        EqualSid(sid, user.user.User.Sid).unwrap();
    }
}

#[cfg(any(test, feature = "testing"))]
pub fn assert_current_user_dacl(path: &Path) {
    use ::windows::Win32::Storage::FileSystem::READ_CONTROL;

    let file = OpenOptions::new()
        .read(true)
        .access_mode(READ_CONTROL.0)
        .share_mode(FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0 | FILE_SHARE_DELETE.0)
        .open(path)
        .unwrap();
    assert_single_current_user_ace(HANDLE(file.as_raw_handle()), true, 0);
}

#[cfg(any(test, feature = "testing"))]
pub fn assert_current_user_dir_dacl(path: &Path) {
    use ::windows::Win32::Storage::FileSystem::READ_CONTROL;

    let dir = open_dir(path, READ_CONTROL.0).unwrap();
    assert_single_current_user_ace(
        HANDLE(dir.as_raw_handle()),
        true,
        DIRECTORY_INHERIT_FLAGS.0 as u8,
    );
}

#[cfg(any(test, feature = "testing"))]
pub fn assert_inherited_current_user_dacl(path: &Path) {
    use ::windows::Win32::Security::INHERITED_ACE;
    use ::windows::Win32::Storage::FileSystem::READ_CONTROL;

    let file = OpenOptions::new()
        .read(true)
        .access_mode(READ_CONTROL.0)
        .share_mode(FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0 | FILE_SHARE_DELETE.0)
        .open(path)
        .unwrap();
    assert_single_current_user_ace(HANDLE(file.as_raw_handle()), false, INHERITED_ACE.0 as u8);
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::os::windows::io::AsRawHandle;

    use ::windows::Win32::Foundation::HANDLE;
    use ::windows::Win32::Security::INHERITED_ACE;
    use ::windows::Win32::Storage::FileSystem::READ_CONTROL;

    #[test]
    fn a_private_file_grants_only_the_current_user_and_inherits_nothing() {
        let dir = std::env::temp_dir().join(format!("obsidian-acl-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("private");
        let mut file = super::create_private(&path).unwrap();
        assert!(std::fs::File::open(&path).is_err());
        file.write_all(b"secret").unwrap();
        drop(file);
        super::assert_current_user_dacl(&path);
        assert_eq!(
            super::create_private(&path).unwrap_err().kind(),
            std::io::ErrorKind::AlreadyExists
        );
        let moved = dir.join("moved");
        std::fs::rename(&path, &moved).unwrap();
        super::assert_current_user_dacl(&moved);
        assert_eq!(std::fs::read(&moved).unwrap(), b"secret");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_private_directory_passes_its_current_user_dacl_to_children() {
        let root = std::env::temp_dir().join(format!("obsidian-dir-acl-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let dir = root.join("nested").join("data");
        super::create_private_dir(&dir).unwrap();
        super::assert_current_user_dir_dacl(&dir);

        let child = dir.join("vault.sqlite-journal");
        std::fs::write(&child, b"journal").unwrap();
        super::assert_inherited_current_user_dacl(&child);

        let subfolder = dir.join("sub");
        std::fs::create_dir(&subfolder).unwrap();
        let handle = super::open_dir(&subfolder, READ_CONTROL.0).unwrap();
        super::assert_single_current_user_ace(
            HANDLE(handle.as_raw_handle()),
            false,
            (INHERITED_ACE.0 | super::DIRECTORY_INHERIT_FLAGS.0) as u8,
        );
        drop(handle);

        let grandchild = subfolder.join("leaf");
        std::fs::write(&grandchild, b"leaf").unwrap();
        super::assert_inherited_current_user_dacl(&grandchild);

        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn an_existing_directory_is_restricted_and_tightens_children() {
        let root =
            std::env::temp_dir().join(format!("obsidian-existing-dir-acl-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let dir = root.join("data");
        std::fs::create_dir_all(&dir).unwrap();
        let before = dir.join("before");
        std::fs::write(&before, b"before").unwrap();

        super::create_private_dir(&dir).unwrap();
        super::assert_current_user_dir_dacl(&dir);
        super::assert_inherited_current_user_dacl(&before);

        let after = dir.join("after");
        std::fs::write(&after, b"after").unwrap();
        super::assert_inherited_current_user_dacl(&after);

        let restricted = root.join("restricted");
        std::fs::create_dir(&restricted).unwrap();
        super::restrict_private_dir(&restricted).unwrap();
        super::assert_current_user_dir_dacl(&restricted);
        let child = restricted.join("child");
        std::fs::write(&child, b"child").unwrap();
        super::assert_inherited_current_user_dacl(&child);

        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_regular_file_at_the_directory_path_is_refused() {
        let root =
            std::env::temp_dir().join(format!("obsidian-file-not-dir-acl-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let file = root.join("not-a-dir");
        std::fs::write(&file, b"plain").unwrap();
        assert!(super::create_private_dir(&file).is_err());
        assert!(super::restrict_private_dir(&file).is_err());
        std::fs::remove_dir_all(&root).unwrap();
    }
}

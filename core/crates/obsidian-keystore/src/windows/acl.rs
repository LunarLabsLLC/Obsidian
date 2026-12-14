use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;

use ::windows::Win32::Foundation::HANDLE;
use ::windows::Win32::Security::Authorization::{SE_FILE_OBJECT, SetSecurityInfo};
use ::windows::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACL, ACL_REVISION, AddAccessAllowedAce, DACL_SECURITY_INFORMATION,
    GetTokenInformation, InitializeAcl, PROTECTED_DACL_SECURITY_INFORMATION, SECURITY_MAX_SID_SIZE,
    TOKEN_QUERY, TOKEN_USER, TokenUser,
};
use ::windows::Win32::Storage::FileSystem::{
    FILE_ALL_ACCESS, FILE_GENERIC_READ, FILE_GENERIC_WRITE, WRITE_DAC,
};
use ::windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

#[repr(C)]
#[derive(Default)]
struct TokenUserBuffer {
    user: TOKEN_USER,
    sid: [u32; SECURITY_MAX_SID_SIZE as usize / size_of::<u32>()],
}

impl TokenUserBuffer {
    fn query(&mut self) -> ::windows::core::Result<()> {
        let mut token = HANDLE::default();
        let mut written = 0;
        unsafe {
            OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token)?;
            let token = OwnedHandle::from_raw_handle(token.0);
            GetTokenInformation(
                HANDLE(token.as_raw_handle()),
                TokenUser,
                Some(std::ptr::from_mut(self).cast()),
                size_of::<Self>() as u32,
                &mut written,
            )
        }
    }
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

pub(crate) fn restrict_to_current_user(file: &File) -> io::Result<()> {
    const ACL_WORDS: usize =
        (size_of::<ACL>() + size_of::<ACCESS_ALLOWED_ACE>() + SECURITY_MAX_SID_SIZE as usize)
            .div_ceil(size_of::<u32>());

    let mut user = TokenUserBuffer::default();
    user.query()?;
    let mut acl_buffer = [0u32; ACL_WORDS];
    let acl = acl_buffer.as_mut_ptr().cast::<ACL>();
    unsafe {
        InitializeAcl(acl, size_of::<[u32; ACL_WORDS]>() as u32, ACL_REVISION)?;
        AddAccessAllowedAce(acl, ACL_REVISION, FILE_ALL_ACCESS.0, user.user.User.Sid)?;
        SetSecurityInfo(
            HANDLE(file.as_raw_handle()),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            None,
            None,
            Some(acl),
            None,
        )
        .ok()?;
    }
    Ok(())
}

#[cfg(any(test, feature = "testing"))]
pub fn assert_current_user_dacl(path: &Path) {
    use ::windows::Win32::Foundation::{HLOCAL, LocalFree};
    use ::windows::Win32::Security::Authorization::GetSecurityInfo;
    use ::windows::Win32::Security::{
        ACE_HEADER, EqualSid, GetAce, GetSecurityDescriptorControl, PSECURITY_DESCRIPTOR,
        SE_DACL_PROTECTED,
    };
    use ::windows::Win32::System::SystemServices::ACCESS_ALLOWED_ACE_TYPE;

    let file = File::open(path).unwrap();
    let mut user = TokenUserBuffer::default();
    user.query().unwrap();
    let mut acl = std::ptr::null_mut();
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    let mut control = 0;
    let mut revision = 0;
    let mut ace = std::ptr::null_mut();
    unsafe {
        GetSecurityInfo(
            HANDLE(file.as_raw_handle()),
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
        GetSecurityDescriptorControl(descriptor, &mut control, &mut revision).unwrap();
        assert_ne!(control & SE_DACL_PROTECTED.0, 0);
        assert!(!acl.is_null());
        assert_eq!((*acl).AceCount, 1);
        GetAce(acl, 0, &mut ace).unwrap();
        let header = &*ace.cast::<ACE_HEADER>();
        assert_eq!(u32::from(header.AceType), ACCESS_ALLOWED_ACE_TYPE);
        assert_eq!(header.AceFlags, 0);
        let ace = ace.cast::<ACCESS_ALLOWED_ACE>();
        assert_eq!((*ace).Mask, FILE_ALL_ACCESS.0);
        let sid = ::windows::Win32::Security::PSID(std::ptr::addr_of_mut!((*ace).SidStart).cast());
        EqualSid(sid, user.user.User.Sid).unwrap();
        let _ = LocalFree(Some(HLOCAL(descriptor.0)));
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;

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
}

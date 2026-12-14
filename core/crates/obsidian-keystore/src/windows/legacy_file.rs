use std::fs::OpenOptions;
use std::io::{self, Read};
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
    BY_HANDLE_FILE_INFORMATION, DELETE, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_SHARE_READ, GetFileInformationByHandle,
    GetVolumeInformationByHandleW, WRITE_DAC,
};
use ::windows::Win32::System::SystemServices::FILE_PERSISTENT_ACLS;
use ::windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use zeroize::Zeroizing;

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

pub(crate) fn read(path: &Path) -> io::Result<Zeroizing<String>> {
    let mut file = OpenOptions::new()
        .read(true)
        .access_mode(FILE_GENERIC_READ.0 | WRITE_DAC.0)
        .share_mode(FILE_SHARE_READ.0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
        .open(path)?;
    let handle = HANDLE(file.as_raw_handle());
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    unsafe { GetFileInformationByHandle(handle, &mut info) }?;
    if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0 || info.nNumberOfLinks != 1 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "linked Secret Key file",
        ));
    }
    let mut volume_flags = 0;
    unsafe {
        GetVolumeInformationByHandleW(handle, None, None, None, Some(&mut volume_flags), None)
    }?;
    if volume_flags & FILE_PERSISTENT_ACLS == 0 {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "the Secret Key volume does not enforce file ACLs",
        ));
    }
    restrict_to_current_user(handle)?;

    let mut text = Zeroizing::new(String::new());
    file.read_to_string(&mut text)?;
    Ok(text)
}

fn restrict_to_current_user(handle: HANDLE) -> ::windows::core::Result<()> {
    const ACL_WORDS: usize =
        (size_of::<ACL>() + size_of::<ACCESS_ALLOWED_ACE>() + SECURITY_MAX_SID_SIZE as usize)
            .div_ceil(size_of::<u32>());

    let mut user = TokenUserBuffer::default();
    user.query()?;
    let mut acl_buffer = [0u32; ACL_WORDS];
    let acl = acl_buffer.as_mut_ptr().cast::<ACL>();
    unsafe {
        InitializeAcl(acl, size_of::<[u32; ACL_WORDS]>() as u32, ACL_REVISION)?;
        AddAccessAllowedAce(
            acl,
            ACL_REVISION,
            FILE_GENERIC_READ.0 | FILE_GENERIC_WRITE.0 | DELETE.0 | WRITE_DAC.0,
            user.user.User.Sid,
        )?;
        SetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            None,
            None,
            Some(acl),
            None,
        )
        .ok()
    }
}

#[cfg(test)]
pub(crate) fn assert_current_user_dacl(path: &Path) {
    use ::windows::Win32::Foundation::{HLOCAL, LocalFree};
    use ::windows::Win32::Security::Authorization::GetSecurityInfo;
    use ::windows::Win32::Security::{
        ACE_HEADER, EqualSid, GetAce, GetSecurityDescriptorControl, PSECURITY_DESCRIPTOR,
        SE_DACL_PROTECTED,
    };
    use ::windows::Win32::System::SystemServices::ACCESS_ALLOWED_ACE_TYPE;

    let file = std::fs::File::open(path).unwrap();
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
        let sid = ::windows::Win32::Security::PSID(std::ptr::addr_of_mut!((*ace).SidStart).cast());
        EqualSid(sid, user.user.User.Sid).unwrap();
        let _ = LocalFree(Some(HLOCAL(descriptor.0)));
    }
}

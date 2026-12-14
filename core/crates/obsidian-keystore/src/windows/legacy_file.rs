use std::fs::OpenOptions;
use std::io::{self, Read};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::Path;

use ::windows::Win32::Foundation::HANDLE;
use ::windows::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_GENERIC_READ, FILE_SHARE_READ, GetFileInformationByHandle, GetVolumeInformationByHandleW,
    WRITE_DAC,
};
use ::windows::Win32::System::SystemServices::FILE_PERSISTENT_ACLS;
use zeroize::Zeroizing;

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
    super::acl::restrict_to_current_user(&file)?;

    let mut text = Zeroizing::new(String::new());
    file.read_to_string(&mut text)?;
    Ok(text)
}

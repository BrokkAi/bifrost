use super::*;
use std::ffi::c_void;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
    GetFileInformationByHandle, GetVolumeInformationByHandleW,
};

#[repr(C)]
struct UnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: *const u16,
}

#[repr(C)]
struct ObjectAttributes {
    length: u32,
    root_directory: *mut c_void,
    object_name: *const UnicodeString,
    attributes: u32,
    security_descriptor: *mut c_void,
    security_quality_of_service: *mut c_void,
}

#[repr(C)]
struct IoStatusBlock {
    status: usize,
    information: usize,
}

#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtCreateFile(
        handle: *mut *mut c_void,
        access: u32,
        attributes: *const ObjectAttributes,
        status: *mut IoStatusBlock,
        size: *const i64,
        file_attributes: u32,
        share: u32,
        disposition: u32,
        options: u32,
        ea: *const c_void,
        ea_length: u32,
    ) -> i32;
    fn NtQueryInformationFile(
        handle: *mut c_void,
        status: *mut IoStatusBlock,
        data: *mut u32,
        length: u32,
        class: u32,
    ) -> i32;
    fn RtlNtStatusToDosError(status: i32) -> u32;
}

fn handle_info(handle: *mut c_void) -> io::Result<BY_HANDLE_FILE_INFORMATION> {
    let mut data = std::mem::MaybeUninit::uninit();
    // SAFETY: data has the size required by the native query.
    unsafe {
        if GetFileInformationByHandle(handle, data.as_mut_ptr()) == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(data.assume_init())
    }
}

pub(super) fn open_root(root: &Path) -> io::Result<Dir> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_BACKUP_SEMANTICS;

    let file = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(7)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(root)?;
    if handle_info(file.as_raw_handle())?.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY == 0 {
        return Err(io::Error::from(io::ErrorKind::NotADirectory));
    }
    Ok(Dir::from_std_file(file))
}

pub(super) fn open_child(dir: &Dir, name: &OsStr, policy: ParentLookupPolicy) -> io::Result<Dir> {
    let units: Vec<_> = name.encode_wide().collect();
    let length = u16::try_from(units.len().saturating_mul(2))
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    let name_string = UnicodeString {
        length,
        maximum_length: length,
        buffer: units.as_ptr(),
    };
    let attrs = ObjectAttributes {
        length: std::mem::size_of::<ObjectAttributes>() as u32,
        root_directory: dir.as_raw_handle(),
        object_name: &name_string,
        attributes: if policy == ParentLookupPolicy::CaseFolding {
            0x40
        } else {
            0
        },
        security_descriptor: std::ptr::null_mut(),
        security_quality_of_service: std::ptr::null_mut(),
    };
    let mut handle = std::ptr::null_mut();
    let mut status = IoStatusBlock {
        status: 0,
        information: 0,
    };
    // SAFETY: all pointers remain valid for the synchronous open.
    let result = unsafe {
        NtCreateFile(
            &mut handle,
            0x0010_00a1,
            &attrs,
            &mut status,
            std::ptr::null(),
            0,
            7,
            1,
            0x0020_0020,
            std::ptr::null(),
            0,
        )
    };
    if result < 0 {
        return Err(io::Error::from_raw_os_error(
            unsafe { RtlNtStatusToDosError(result) } as i32,
        ));
    }
    // SAFETY: NtCreateFile returned a new owned handle.
    let file = unsafe { File::from_raw_handle(handle) };
    let attributes = handle_info(handle)?.dwFileAttributes;
    if attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(refuse_with(
            Path::new(name),
            ContainedReadRefusalCause::UnfollowedLink,
        ));
    }
    if attributes & FILE_ATTRIBUTE_DIRECTORY == 0 {
        return Err(io::Error::from(io::ErrorKind::NotADirectory));
    }
    Ok(Dir::from_std_file(file))
}

pub(super) fn is_nofollow_link(_: &io::Error) -> bool {
    false
}

pub(super) fn directory_info(dir: &Dir) -> io::Result<(DirectoryIdentity, ParentLookupPolicy)> {
    let handle = dir.as_raw_handle();
    let info = handle_info(handle)?;
    let mut flags = 0;
    let mut status = IoStatusBlock {
        status: 0,
        information: 0,
    };
    let mut filesystem = [0_u16; 32];
    // SAFETY: both queries receive correctly sized writable buffers.
    let policy = unsafe {
        if NtQueryInformationFile(handle, &mut status, &mut flags, 4, 71) < 0 {
            ParentLookupPolicy::Uncertain
        } else if flags & 1 != 0 {
            ParentLookupPolicy::ExactSensitive
        } else if GetVolumeInformationByHandleW(
            handle,
            std::ptr::null_mut(),
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            filesystem.as_mut_ptr(),
            filesystem.len() as u32,
        ) != 0
            && filesystem.starts_with(&[78, 84, 70, 83, 0])
        {
            ParentLookupPolicy::CaseFolding
        } else {
            ParentLookupPolicy::Uncertain
        }
    };
    Ok((
        DirectoryIdentity {
            volume: u64::from(info.dwVolumeSerialNumber),
            file: (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow),
            mount: 0,
        },
        policy,
    ))
}

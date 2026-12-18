# A. Raw Device Access on Windows

Research notes for the recovery tool's device-access layer. Every claim below was checked
against the cited source on 2026-12-18. Items that could not be verified against a primary
source are explicitly marked `UNVERIFIED:`.

Primary sources:

- CreateFileW ("Physical Disks and Volumes" section): <https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-createfilew>
- File Buffering (FILE_FLAG_NO_BUFFERING alignment rules): <https://learn.microsoft.com/en-us/windows/win32/fileio/file-buffering>
- KB942448, file system / storage stack restrictions in Vista+: <https://mskb.pkisolutions.com/kb/942448> (archived Microsoft KB)
- FSCTL_LOCK_VOLUME: <https://learn.microsoft.com/en-us/windows/win32/api/winioctl/ni-winioctl-fsctl_lock_volume>
- FSCTL_DISMOUNT_VOLUME: <https://learn.microsoft.com/en-us/windows/win32/api/winioctl/ni-winioctl-fsctl_dismount_volume>
- FSCTL_ALLOW_EXTENDED_DASD_IO: <https://learn.microsoft.com/en-us/windows/win32/api/winioctl/ni-winioctl-fsctl_allow_extended_dasd_io>
- IOCTL_DISK_GET_LENGTH_INFO: <https://learn.microsoft.com/en-us/windows/win32/api/winioctl/ni-winioctl-ioctl_disk_get_length_info>
- IOCTL_DISK_GET_DRIVE_GEOMETRY_EX: <https://learn.microsoft.com/en-us/windows/win32/api/winioctl/ni-winioctl-ioctl_disk_get_drive_geometry_ex>
- IOCTL_STORAGE_QUERY_PROPERTY / STORAGE_DEVICE_DESCRIPTOR: <https://learn.microsoft.com/en-us/windows/win32/api/winioctl/ni-winioctl-ioctl_storage_query_property>, <https://learn.microsoft.com/en-us/windows/win32/api/winioctl/ns-winioctl-storage_device_descriptor>
- IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS: <https://learn.microsoft.com/en-us/windows/win32/api/winioctl/ni-winioctl-ioctl_volume_get_volume_disk_extents>
- System error codes: <https://learn.microsoft.com/en-us/windows/win32/debug/system-error-codes--0-499-> and <https://learn.microsoft.com/en-us/windows/win32/debug/system-error-codes--1000-1299->
- GNU ddrescue manual: <https://www.gnu.org/software/ddrescue/manual/ddrescue_manual.html>
- windows-sys crate: <https://docs.rs/windows-sys/latest/windows_sys/Win32/Storage/FileSystem/fn.CreateFileW.html>

---

## A.1 Opening `\\.\PhysicalDriveN` and `\\.\E:` read-only with CreateFileW

### Device paths

From the CreateFileW docs ("Physical Disks and Volumes"):

- Physical disk: `\\.\PhysicalDriveX` — "Hard disk numbers start at zero." Example: `"\\.\PhysicalDrive0"` opens the first physical drive.
- Volume: `\\.\X:` — "Do not use a trailing backslash (\), which indicates the root directory of a drive." `\\.\C:` opens the C: *volume*; `\\.\C:\` opens the *file system* of C: — a critical one-character difference.
- A volume can also be opened by its volume GUID path (`\\?\Volume{GUID}` — see `FindFirstVolumeW`; strip the trailing backslash before CreateFileW for raw access).

### Required parameters (verified against CreateFileW docs)

The docs list three requirements for direct access to succeed:

> "The caller must have administrative privileges."
> "The dwCreationDisposition parameter must have the OPEN_EXISTING flag."
> "When opening a volume or floppy disk, the dwShareMode parameter must have the FILE_SHARE_WRITE flag."

For our read-only tool:

| Parameter | Value | Why |
|---|---|---|
| `dwDesiredAccess` | `GENERIC_READ` | Read-only. **Never** pass `GENERIC_WRITE` — structurally enforce this in our API. `0` is also legal and lets you query metadata/IOCTLs without read access ("The dwDesiredAccess parameter can be zero, allowing the application to query device attributes without accessing a device"). |
| `dwShareMode` | `FILE_SHARE_READ \| FILE_SHARE_WRITE` | For a volume, `FILE_SHARE_WRITE` is *mandatory* (above). The share mode does not grant us write access; it declares what *other* handles may do. The OS and other processes already hold read/write handles to a mounted volume/disk, so refusing to share write would make our open fail with `ERROR_SHARING_VIOLATION` (32). The FSCTL_LOCK_VOLUME and FSCTL_ALLOW_EXTENDED_DASD_IO docs repeat the same requirement: "The application must also specify the FILE_SHARE_READ and FILE_SHARE_WRITE flags in the dwShareMode parameter." |
| `lpSecurityAttributes` | `NULL` | — |
| `dwCreationDisposition` | `OPEN_EXISTING` | Required (above). Anything else is meaningless for a device and fails. |
| `dwFlagsAndAttributes` | `0` or `FILE_FLAG_NO_BUFFERING` (see A.2) | Volume handles are usually non-cached anyway: "You should assume that all Microsoft file systems open volume handles as noncached... It is recommended on all file systems that you open volume handles as noncached, and follow the noncached I/O restrictions." So: always obey the no-buffering alignment rules on device handles, whether or not we pass the flag. |
| `hTemplateFile` | `NULL` (`0`) | — |

### Elevation / privileges

- The CreateFileW docs are explicit: **"The caller must have administrative privileges"** for direct access to a disk or volume, and "Direct access to the disk or to a volume is restricted" (only "Windows Server 2003 and Windows XP: Direct access to the disk or to a volume is not restricted in this manner").
- In practice this means the process must run elevated (UAC "Run as administrator"). A non-elevated process opening `\\.\PhysicalDrive0` with `GENERIC_READ` fails and `GetLastError()` returns **`ERROR_ACCESS_DENIED` (5)** — "Access is denied." (error value verified against the system error code list; that this is the specific code returned for a non-elevated open is consistent with the access-denied semantics and with wide practical experience, but the CreateFileW page itself does not spell out the code).
- `SE_BACKUP_NAME` / `FILE_FLAG_BACKUP_SEMANTICS` does **not** bypass this: per the CreateFileW docs it causes the system to override *file* security checks for backup/restore. Device objects (`\Device\HarddiskN\Partition0`) are protected by device ACLs granting access to the Administrators group, not by file-system ACLs. UNVERIFIED: whether some removable-media device ACLs allow non-admin read on specific systems (Microsoft shipped policy knobs for removable media ACLs, e.g. KB2820833); treat "must be elevated" as the rule and detect/report `ERROR_ACCESS_DENIED` with a "please run as administrator" message.
- The app should declare `requestedExecutionLevel level="requireAdministrator"` in its manifest (or relaunch itself elevated) so the failure mode is never hit.

### Rust (windows-sys) — opening a device read-only

`windows-sys` module path verified on docs.rs: `windows_sys::Win32::Storage::FileSystem::CreateFileW(lpfilename: PCWSTR, dwdesiredaccess: u32, dwsharemode: FILE_SHARE_MODE, lpsecurityattributes: *const SECURITY_ATTRIBUTES, dwcreationdisposition: FILE_CREATION_DISPOSITION, dwflagsandattributes: FILE_FLAGS_AND_ATTRIBUTES, htemplatefile: HANDLE) -> HANDLE`.

```rust
use windows_sys::Win32::Foundation::{GetLastError, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_NO_BUFFERING, FILE_SHARE_READ, FILE_SHARE_WRITE, GENERIC_READ,
    OPEN_EXISTING,
};

/// Newtype that can only ever be a read-only handle. There is deliberately
/// no constructor that accepts a write access mask: the "source device is
/// read-only" rule is enforced by the type system, not by discipline.
pub struct ReadOnlyDevice(HANDLE);

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

impl ReadOnlyDevice {
    /// `path` is e.g. r"\\.\PhysicalDrive2" or r"\\.\E:".
    pub fn open(path: &str) -> std::io::Result<Self> {
        let wide = to_wide(path);
        // SAFETY: wide is a valid NUL-terminated UTF-16 string; all other
        // arguments are plain values per the CreateFileW contract.
        let h = unsafe {
            CreateFileW(
                wide.as_ptr(),
                GENERIC_READ,                        // read-only, always
                FILE_SHARE_READ | FILE_SHARE_WRITE,  // required for volumes; lets the OS keep its handles
                std::ptr::null(),
                OPEN_EXISTING,                       // required for devices
                FILE_FLAG_NO_BUFFERING,              // we do our own aligned, sequential reads
                0,
            )
        };
        if h == INVALID_HANDLE_VALUE {
            // ERROR_ACCESS_DENIED (5) here almost always means "not elevated".
            return Err(std::io::Error::from_raw_os_error(unsafe { GetLastError() } as i32));
        }
        Ok(Self(h))
    }
}

impl Drop for ReadOnlyDevice {
    fn drop(&mut self) {
        unsafe { windows_sys::Win32::Foundation::CloseHandle(self.0) };
    }
}
```

Rust note (for the React-background reader): the `unsafe` block is required because FFI into
Win32 can't be checked by the compiler; we keep each `unsafe` tiny and wrap the result in a
safe newtype (`ReadOnlyDevice`) whose public API simply has no write path. That is how
"structurally impossible to write to a source device" is implemented in Rust.

### Note on reads vs writes (why read-only is also the *easy* path)

Since Vista, Windows blocks direct **writes** to disk/volume regions covered by a mounted
file system unless the volume is locked/dismounted (KB942448, see A.4). The KB describes
write restrictions only; **reads are not subject to these restrictions** — "The changes to
the file system and to the storage stack do not apply if the volume is not mounted or if
the volume has no file system" and all the listed conditions concern write requests.
Reading a mounted volume or whole physical disk with an elevated handle is allowed.
(UNVERIFIED edge case: some third-party filter drivers / BitLocker configurations can fail
raw reads of particular regions; handle read errors gracefully regardless.)

---

## A.2 Sector size, device size, and alignment rules

### Which IOCTL is authoritative for size?

- **`IOCTL_DISK_GET_LENGTH_INFO`** — "Retrieves the length of the specified disk, volume, or partition" into `GET_LENGTH_INFORMATION { Length: i64 }`. Works on both volume handles and physical-disk handles. This is the **authoritative byte-exact size** and what we should use. The docs add: "This operation should be used instead of IOCTL_DISK_GET_PARTITION_INFO_EX for volumes that do not have partition info." Quirk documented on the same page: "Volume handles do not have access to the full volume. To read or write to the last few sectors of a volume, you must call FSCTL_ALLOW_EXTENDED_DASD_IO" (see A.4).
- **`IOCTL_DISK_GET_DRIVE_GEOMETRY_EX`** — returns `DISK_GEOMETRY_EX`: the legacy CHS geometry (`DISK_GEOMETRY`, which contains **`BytesPerSector`** — the *logical* sector size) plus `DiskSize` (a byte-exact LARGE_INTEGER). The CHS fields (Cylinders/TracksPerCylinder/SectorsPerTrack) are fabricated compatibility values on modern hardware — never compute size as C*H*S*BytesPerSector; use `DiskSize` or GET_LENGTH_INFO. Use this IOCTL primarily for `BytesPerSector`.
- **`IOCTL_STORAGE_READ_CAPACITY`** — Vista+, returns `STORAGE_READ_CAPACITY { BlockLength, NumberOfBlocks, DiskLength }` straight from the device (<https://learn.microsoft.com/en-us/windows/win32/api/winioctl/ni-winioctl-ioctl_storage_read_capacity>). Useful cross-check; UNVERIFIED: some USB card-reader bridges report this less reliably than the disk driver's GET_LENGTH_INFO.

**Decision:** use `IOCTL_DISK_GET_LENGTH_INFO` for size (on both disks and volumes),
`IOCTL_DISK_GET_DRIVE_GEOMETRY_EX` for logical `BytesPerSector`, and
`IOCTL_STORAGE_QUERY_PROPERTY(StorageAccessAlignmentProperty)` for the *physical* sector
size. For removable cards behind USB readers these are the same calls — the disk class
driver answers them; do not try to parse capacity from the filesystem.

### 512e vs 4Kn (logical vs physical sectors)

From the File Buffering page, on "Advanced Format" drives:

> "Logical Sector: The unit that is used for logical block addressing for the media... the smallest unit of write that the storage can accept."
> "Physical Sector: The unit for which read and write operations to the device are completed in a single operation."

- **512e** drives report 512-byte *logical* sectors (all addressing, alignment, and sizes are in 512-byte units) atop 4096-byte *physical* sectors.
- **4Kn** drives report 4096-byte logical sectors; all offsets/lengths must then be multiples of 4096.
- "Most current Windows APIs, such as IOCTL_DISK_GET_DRIVE_GEOMETRY and GetDiskFreeSpace, will return the logical sector size, but the physical sector size can be retrieved through the IOCTL_STORAGE_QUERY_PROPERTY control code... in the BytesPerPhysicalSector member in the STORAGE_ACCESS_ALIGNMENT_DESCRIPTOR structure."
- "Microsoft strongly recommends that developers align unbuffered I/O to the physical sector size."

For us: **correctness** requires logical-sector alignment; **performance** wants
physical-sector (and ideally much larger) reads. Our imager will read in large
logical-sector-aligned chunks (e.g. 1-4 MiB), which satisfies both.

### Alignment rules for ReadFile on a no-buffering/device handle

From the File Buffering page ("Alignment and File Access Requirements"):

> "File access sizes, including the optional file offset in the OVERLAPPED structure, if specified, must be for a number of bytes that is an integer multiple of the volume sector size."
> "File access buffer addresses for read and write operations should be physical sector-aligned... Depending on the disk, this requirement may not be enforced."

So, for reads on a raw device handle:

1. **Offset** must be a multiple of the (logical) sector size — enforced.
2. **Length** must be a multiple of the (logical) sector size — enforced.
3. **Buffer address** should be physical-sector aligned — "may not be enforced" depending
   on the device, but we must do it anyway (allocate with an aligned allocator;
   `std::alloc::alloc` with `Layout::from_size_align(len, 4096)` in Rust, which matches
   the VirtualAlloc page-alignment guidance in the docs).

**Error on violation:** a misaligned offset or length makes `ReadFile` fail with
`GetLastError() == ERROR_INVALID_PARAMETER` (87, "The parameter is incorrect.").
The error *value* is verified from the system error code list; the File Buffering page
itself says the operation "will fail" without naming the code — that
ERROR_INVALID_PARAMETER is what comes back is the universally observed behavior
(UNVERIFIED against a Microsoft page that states the code explicitly; our unit tests
should assert it empirically on CI). Note also `ERROR_OFFSET_ALIGNMENT_VIOLATION` (327,
"The command specified a data offset that does not align to the device's
granularity/alignment") exists for device-level alignment faults.

### Rust: geometry + length

```rust
use windows_sys::Win32::System::IO::DeviceIoControl;
use windows_sys::Win32::System::Ioctl::{
    DISK_GEOMETRY_EX, GET_LENGTH_INFORMATION, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX,
    IOCTL_DISK_GET_LENGTH_INFO,
};

impl ReadOnlyDevice {
    pub fn length_bytes(&self) -> std::io::Result<u64> {
        let mut info: GET_LENGTH_INFORMATION = unsafe { std::mem::zeroed() };
        let mut returned = 0u32;
        let ok = unsafe {
            DeviceIoControl(
                self.0,
                IOCTL_DISK_GET_LENGTH_INFO,
                std::ptr::null(), 0,
                &mut info as *mut _ as *mut _,
                std::mem::size_of::<GET_LENGTH_INFORMATION>() as u32,
                &mut returned,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 { return Err(std::io::Error::last_os_error()); }
        Ok(info.Length as u64)
    }

    pub fn bytes_per_sector(&self) -> std::io::Result<u32> {
        // DISK_GEOMETRY_EX is variable-length; the fixed prefix is enough for
        // Geometry.BytesPerSector and DiskSize, but pass a generous buffer.
        let mut buf = [0u8; 512];
        let mut returned = 0u32;
        let ok = unsafe {
            DeviceIoControl(
                self.0,
                IOCTL_DISK_GET_DRIVE_GEOMETRY_EX,
                std::ptr::null(), 0,
                buf.as_mut_ptr() as *mut _,
                buf.len() as u32,
                &mut returned,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 { return Err(std::io::Error::last_os_error()); }
        // SAFETY: buffer is larger than DISK_GEOMETRY_EX's fixed prefix and the
        // kernel filled at least `returned` bytes.
        let geo = unsafe { &*(buf.as_ptr() as *const DISK_GEOMETRY_EX) };
        Ok(geo.Geometry.BytesPerSector)
    }
}
```

(For physical sector size: `IOCTL_STORAGE_QUERY_PROPERTY` with
`PropertyId = StorageAccessAlignmentProperty`, output `STORAGE_ACCESS_ALIGNMENT_DESCRIPTOR
.BytesPerPhysicalSector` — per the File Buffering page.)

---

## A.3 Enumerating drives with human-readable info

### Strategy

1. **Find physical drives.** Simplest robust approach: try to open
   `\\.\PhysicalDrive0` ... `\\.\PhysicalDrive63` with `dwDesiredAccess = 0` (metadata-only
   open — per CreateFileW docs this "can also be used for reading statistics without
   requiring higher-level data read/write permission") and keep the ones that open.
   Alternative: SetupAPI/CfgMgr32 (`SetupDiGetClassDevsW` with `GUID_DEVINTERFACE_DISK`)
   enumerates exactly the present disks and yields the device interface path — more code,
   no probing. Either is acceptable; probing is fine for N ≤ 64.
2. **Per drive, query `IOCTL_STORAGE_QUERY_PROPERTY` with `StorageDeviceProperty`** →
   `STORAGE_DEVICE_DESCRIPTOR` (verified structure):
   - `VendorIdOffset`, `ProductIdOffset`, `ProductRevisionOffset`, `SerialNumberOffset` —
     each is "the byte offset from the beginning of the structure to a null-terminated
     ASCII string"; **zero means the field is absent**. Strings are often space-padded —
     trim them.
   - `BusType: STORAGE_BUS_TYPE` — "indicates the type of bus to which the device is
     connected": `BusTypeUsb` (7), `BusTypeAta` (3), `BusTypeSata` (11), `BusTypeSd` (12),
     `BusTypeMmc` (13), `BusTypeNvme` (17), etc. This is how the UI says "USB" vs "NVMe".
   - `RemovableMedia: BOOLEAN` — "Indicates when TRUE that the device's media (if any) is
     removable." Caution: many USB hard drives report FALSE here while still being
     external; show `BusTypeUsb` as "external/USB" regardless of this flag.
   - Buffer sizing, from the Remarks: "An application can determine the required buffer
     size by issuing a IOCTL_STORAGE_QUERY_PROPERTY control code passing a
     STORAGE_DESCRIPTOR_HEADER structure for the output buffer, and then using the
     returned Size member... to allocate a buffer of the proper size." (Or just pass a
     1-2 KiB buffer up front.)
   - This IOCTL works on a handle opened with `dwDesiredAccess = 0`, so enumeration can
     show the device list even before any read happens. (Admin is still required to open
     the device path at all on typical systems; UNVERIFIED: zero-access opens of
     PhysicalDriveN may succeed without elevation on some configurations — do not rely
     on it.)
3. **Size** via `IOCTL_DISK_GET_LENGTH_INFO` (A.2) — this also works for SD cards behind
   USB readers; never derive capacity from geometry CHS fields.
4. **Map disks ↔ drive letters** so the UI can print "SanDisk Ultra 32GB USB (E:)":
   - Enumerate volumes with `FindFirstVolumeW`/`FindNextVolumeW` (volume GUID paths), get
     their letters/mount points with `GetVolumePathNamesForVolumeNameW`; or start from
     `GetLogicalDrives()` bitmask for the simple letters-only case.
   - For each volume, open `\\.\X:` (access 0) and call
     **`IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS`** → `VOLUME_DISK_EXTENTS` containing
     `DISK_EXTENT { DiskNumber, StartingOffset, ExtentLength }[]`. The CreateFileW docs
     confirm: "To obtain the physical drive identifier for a volume... This control code
     returns the disk number and offset for each of the volume's one or more extents; a
     volume can span multiple physical disks." If the fixed-size output buffer is too
     small (multi-extent dynamic/Storage Spaces volumes), the call fails with
     `ERROR_MORE_DATA` (234, "More data is available.") — retry with a larger buffer
     sized from `NumberOfDiskExtents`.
   - Invert that mapping to list, per physical drive, the volume letters on it.

### Why direct IOCTLs instead of WMI / PowerShell `Get-Disk`?

- WMI (`Win32_DiskDrive`, or `MSFT_Disk` via the Storage Management API that `Get-Disk`
  wraps) ultimately surfaces the same IOCTL data but adds: a COM/WinRM dependency, a
  service that can be disabled or broken (recovery scenarios!), 100ms-seconds of latency,
  and string-parsing ambiguity. A recovery tool must keep working on a sick system with a
  minimal dependency surface; direct IOCTLs are synchronous, dependency-free, and give us
  typed data.
- SetupAPI/CfgMgr32 remains useful for one thing IOCTLs don't give: the "friendly name"
  (`SPDRP_FRIENDLYNAME`) and reliable hot-plug enumeration/notifications
  (`CM_Register_Notification`). Worth adding later for device-arrival refresh in the UI.

### Rust sketch (device descriptor)

```rust
use windows_sys::Win32::System::Ioctl::{
    IOCTL_STORAGE_QUERY_PROPERTY, STORAGE_PROPERTY_QUERY, STORAGE_DEVICE_DESCRIPTOR,
    StorageDeviceProperty, PropertyStandardQuery,
};

fn read_cstr_at(buf: &[u8], off: u32) -> Option<String> {
    if off == 0 { return None; } // zero offset == field absent (per docs)
    let s = &buf[off as usize..];
    let end = s.iter().position(|&b| b == 0)?;
    Some(String::from_utf8_lossy(&s[..end]).trim().to_string())
}

pub struct DeviceInfo {
    pub vendor: Option<String>,
    pub product: Option<String>,
    pub serial: Option<String>,
    pub bus_type: u32,        // STORAGE_BUS_TYPE
    pub removable: bool,
}

impl ReadOnlyDevice {
    pub fn device_info(&self) -> std::io::Result<DeviceInfo> {
        let mut query: STORAGE_PROPERTY_QUERY = unsafe { std::mem::zeroed() };
        query.PropertyId = StorageDeviceProperty;
        query.QueryType = PropertyStandardQuery;
        let mut out = vec![0u8; 2048]; // generous; or two-phase via STORAGE_DESCRIPTOR_HEADER
        let mut returned = 0u32;
        let ok = unsafe {
            windows_sys::Win32::System::IO::DeviceIoControl(
                self.0,
                IOCTL_STORAGE_QUERY_PROPERTY,
                &query as *const _ as *const _,
                std::mem::size_of::<STORAGE_PROPERTY_QUERY>() as u32,
                out.as_mut_ptr() as *mut _,
                out.len() as u32,
                &mut returned,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 { return Err(std::io::Error::last_os_error()); }
        let d = unsafe { &*(out.as_ptr() as *const STORAGE_DEVICE_DESCRIPTOR) };
        Ok(DeviceInfo {
            vendor:  read_cstr_at(&out, d.VendorIdOffset),
            product: read_cstr_at(&out, d.ProductIdOffset),
            serial:  read_cstr_at(&out, d.SerialNumberOffset),
            bus_type: d.BusType as u32,
            removable: d.RemovableMedia != 0,
        })
    }
}
```

---

## A.4 FSCTL_LOCK_VOLUME / FSCTL_DISMOUNT_VOLUME / FSCTL_ALLOW_EXTENDED_DASD_IO

### The Vista+ write restrictions (context)

KB942448 (Vista/Server 2008 file-system and storage-stack changes) restricts **direct
writes** to volume and disk handles. A write to a *volume* handle succeeds only if one of:
the sectors are boot sectors; the sectors are outside file-system space; the volume is
implicitly locked via exclusive write access; the volume is explicitly locked
(FSCTL_LOCK_VOLUME) or dismounted; or (kernel-only) `SL_FORCE_DIRECT_WRITE` is set. A
write to a *disk* handle succeeds only where the sectors fall outside any volume, within
an explicitly locked mounted volume, or within a volume that "is not mounted or... has no
file system." The KB states: "The changes to the file system and to the storage stack do
not apply if the volume is not mounted or if the volume has no file system."

**These are write restrictions. Our tool never writes to the source, so none of this
gating applies to our reads of mounted volumes or whole disks.** That is the single most
important simplification of being strictly read-only.

### FSCTL_LOCK_VOLUME (verified)

- "Locks a volume if it is not in use. A locked volume can be accessed only through
  handles to the file object that locks the volume."
- "If there are any open files on the volume, this operation will fail. Conversely,
  success of this operation indicates there are no open files."
- "If the specified volume is a system volume or contains a page file, the operation fails."
- "The system flushes all cached data to the volume before locking it."
- "The NTFS file system treats a locked volume as a dismounted volume."
- Released by FSCTL_UNLOCK_VOLUME or automatically when the handle closes.

**When would a read-only recovery tool want it?** Only to get a *consistent* snapshot: a
mounted volume can be written by the OS/other apps while we image it, so the image can be
internally inconsistent (e.g. MFT read at t0, data at t1). Locking prevents that — but it
fails whenever anything has a file open on the volume, and it is impossible for the
system volume.

### FSCTL_DISMOUNT_VOLUME (verified)

- "Dismounts a volume regardless of whether or not the volume is currently in use, which
  can have unpredictable results for those processes if they do not hold a lock on the
  volume." — i.e., forcibly invalidates other processes' file handles; **data loss risk
  for the user's other applications**.
- "If the specified volume is locked by another process, the operation fails. To prevent
  another process from locking the volume, lock it as soon as you open it."
- "The operating system tries to mount an unmounted volume as soon as an attempt is made
  to access it" — so a dismount without holding a lock is transient ("without a successful
  lock operation, a dismounted volume may be remounted by any process at any time", per
  the FSCTL_LOCK_VOLUME remarks).

### FSCTL_ALLOW_EXTENDED_DASD_IO (verified)

- "Volume handles do not have access to the full volume. To read or write to the last few
  sectors of a volume, you must call FSCTL_ALLOW_EXTENDED_DASD_IO, which instructs the
  file system to not perform any boundary checks." (IOCTL_DISK_GET_LENGTH_INFO remarks;
  same statement in CreateFileW remarks.)
- It "allows access to hidden sectors... between the first sector of the partition (the
  boot parameter block) and the first useful sector" and "to lost clusters, which might
  exist between the last useful cluster and the end of the partition."
- After it, "I/O requests... are passed directly to the device driver. If these
  subsequent calls request data beyond the partition boundary, the driver causes them to
  fail." It is a per-handle flag with no input/output buffer. It is harmless for a
  read-only handle (the scary wording in the docs concerns subsequent *writes*).

### Recommended policy for our tool

1. **Imaging a whole physical disk (`recover image --device N`)**: open
   `\\.\PhysicalDriveN` read-only; **no lock, no dismount**. Reads are unrestricted; we
   must not yank volumes out from under the user's running apps. Warn in the UI that the
   device is "live" and that, for a *source being actively written*, the image may be
   slightly inconsistent — and that unplugging/re-plugging with no apps using it, or
   imaging from WinPE, gives a perfect snapshot.
2. **Imaging/scanning a volume (`\\.\E:`)**: open read-only, immediately issue
   `FSCTL_ALLOW_EXTENDED_DASD_IO` so the tail sectors (FAT32 backup boot sector region,
   NTFS backup boot sector at the last sector) are readable; then *offer* (off by
   default) a `--lock` option that tries `FSCTL_LOCK_VOLUME` for a consistent snapshot
   and reports "volume is in use" if it fails. **Never** use `FSCTL_DISMOUNT_VOLUME` on a
   drive the user may be using — it invalidates other apps' handles; if we ever add it,
   only after an explicit, scary confirmation, and only after a successful lock (lock
   then dismount is the documented safe order).
3. We never need a lock to *read*; we need admin to *open*. Keep those two facts distinct
   in error messages.

---

## A.5 Bad sectors: errors, retry/skip strategy, and what ddrescue teaches

### What ReadFile returns on an unreadable sector

Verified error codes (WinError.h, system error code lists):

| Code | Value | Message | Typical cause |
|---|---|---|---|
| `ERROR_CRC` | 23 (0x17) | "Data error (cyclic redundancy check)." | The classic unreadable/bad sector: the drive returned a medium error (ECC failure). |
| `ERROR_SECTOR_NOT_FOUND` | 27 (0x1B) | "The drive cannot find the sector requested." | Address mark/servo failure; also seen past the end of odd USB bridges. |
| `ERROR_SEEK` | 25 (0x19) | "The drive cannot locate a specific area or track on the disk." | Mechanical/servo problems. |
| `ERROR_READ_FAULT` | 30 (0x1E) | "The system cannot read from the specified device." | Generic device read failure. |
| `ERROR_IO_DEVICE` | 1117 (0x45D) | "The request could not be performed because of an I/O device error." | Generic device error, common from USB bridges on bad sectors or resets. |
| `ERROR_DEVICE_NOT_CONNECTED` | 1167 (0x48F) | "The device is not connected." | USB device dropped off the bus (often after a bridge firmware hang on a bad read). |
| `ERROR_NO_MEDIA_IN_DRIVE` | 1112 (0x458) | "No media in drive." | Card removed / reader lost the card. |
| `ERROR_SEM_TIMEOUT` | 121 (0x79) | "The semaphore timeout period has expired." | Storage stack timeout — a drive that hangs instead of erroring. |
| `ERROR_DISK_OPERATION_FAILED` | 1127 (0x467) | "While accessing the hard disk, a disk operation failed even after retries." | The class driver already retried and gave up. |
| `ERROR_GEN_FAILURE` | 31 (0x1F) | "A device attached to the system is not functioning." | Catch-all hardware failure. |

Which of these you get for a given medium error depends on the bus and bridge chip, so
**treat any ReadFile failure mid-device as "this range is bad," record the exact code in
the sidecar log, and move on** — do not enumerate "known" codes in control flow.
(UNVERIFIED: there is no Microsoft doc mapping SCSI/ATA sense data → Win32 codes for the
read path; the table above is error-list-verified values plus field experience.)

Two practical Windows-specific behaviors to design around (UNVERIFIED, widely reported in
practice; verify empirically during Phase 1 testing):

- A single large ReadFile that covers one bad sector typically fails the *whole* request
  with no partial data and no indication of *which* sector failed — hence
  bisect/trim-style recovery (below) rather than per-error single-sector fallback
  everywhere.
- Failing drives can stall a synchronous ReadFile for many seconds (storage stack
  timeouts + class-driver retries). Issue reads on a worker thread (or OVERLAPPED with
  `CancelIoEx`) so the UI stays responsive and cancellation works; after repeated
  timeouts on USB devices expect `ERROR_DEVICE_NOT_CONNECTED` and support resume.

### GNU ddrescue's algorithm (from the ddrescue manual)

ddrescue is the reference design for reading failing media. Verified against the manual
(<https://www.gnu.org/software/ddrescue/manual/ddrescue_manual.html>):

- Guiding principle: it "tries to rescue the good parts first, scheduling reads inside
  bad (or slow) areas for later." Get the maximum data off the drive before stressing it.
- **Phase 1 — Copying** (multiple passes): read in *large* blocks; "the first pass reads
  the non-tried parts of the input file, marking the failed blocks as non-trimmed and
  skipping beyond them." Later passes run in alternating directions and retry skipped/
  slow areas. Large-block-first matters because per-request overhead is amortized and,
  more importantly, the head stays out of damaged regions: the manual notes the old
  divide-and-conquer approach "caused a lot of head movement, which is bad for the
  drive," and tools that keep grinding small reads at an error keep the drive working in
  exactly the damaged area.
- **Phase 2 — Trimming**: "Try again sector by sector the edges of the large block reads
  failed during the copying phase" — i.e., binary-search the exact bad-sector boundaries
  of each failed big block, reading forward from the start edge and backward from the end
  edge one sector at a time.
- **Phase 3 — Sweeping/Scraping**: "Scrape together, sector by sector, the data not
  recovered nor marked as bad-sector by the copying, trimming, or sweeping phases" — the
  slow, last-resort pass over the remaining non-trimmed interior.
- **Phase 4 — Retrying**: optionally re-attempt known-bad sectors a bounded number of
  times ("Ddrescue can't know if a bad sector is unrecoverable or if it will be
  eventually read after some retries.").
- **The mapfile**: a small on-disk state file recording each range's status (non-tried /
  non-trimmed / non-scraped / bad-sector / finished). "The mapfile is an essential part of
  ddrescue's effectiveness." It is "periodically saved to disc, as well as when ddrescue
  finishes or is interrupted," so "you may interrupt the rescue at any time and resume it
  later at the same point." A `.bak` copy guards against crashes mid-save.

### What our imager (`recover image`) should copy from this

1. **Large aligned reads first** (1-4 MiB, logical-sector aligned), writing to a sparse
   output image at the same offsets.
2. On a failed big read: **mark the whole range "untrimmed" in our map, skip forward**
   (don't retry inline), keep copying the easy areas.
3. After the first pass: **trim** untrimmed ranges from both edges sector-by-sector, then
   **scrape** the interiors sector-by-sector; then optional bounded **retries** of bad
   sectors (`--retry-passes N`, default 0 or 1 — failing flash/USB media often dies
   entirely; data first).
4. **Mapfile sidecar** (ddrescue-compatible format if practical — it's a simple text
   format, and compatibility would let users continue a rescue with ddrescue or vice
   versa): statuses per range, flushed periodically and on Ctrl-C → free resumability and
   the "sidecar log of which ranges failed" requirement in one artifact.
5. Timeout-aware reads with cancellation; on device disappearance
   (`ERROR_DEVICE_NOT_CONNECTED`), save the map and tell the user to re-plug and resume.

---

## Key takeaways for our design

1. **Open**: `CreateFileW(r"\\.\PhysicalDriveN" | r"\\.\E:", GENERIC_READ, FILE_SHARE_READ|FILE_SHARE_WRITE, NULL, OPEN_EXISTING, FILE_FLAG_NO_BUFFERING, 0)` — elevation (admin) required; `ERROR_ACCESS_DENIED` (5) ⇒ "run as administrator". Wrap the handle in a `ReadOnlyDevice` newtype with no write path at all.
2. **Reads are not blocked** by the Vista+ direct-access restrictions — those gate *writes* to mounted-filesystem regions. Being strictly read-only means we never fight the OS.
3. **Alignment is non-negotiable**: offset and length must be multiples of the logical sector size (512 or 4096); misalignment ⇒ `ERROR_INVALID_PARAMETER` (87). Align buffers to 4096 always (covers 4Kn and physical-sector alignment on 512e).
4. **Size** from `IOCTL_DISK_GET_LENGTH_INFO`; **logical sector size** from `IOCTL_DISK_GET_DRIVE_GEOMETRY_EX.Geometry.BytesPerSector`; never trust CHS fields; physical sector size from `StorageAccessAlignmentProperty` for performance tuning only.
5. **Enumeration** via direct IOCTLs: probe `\\.\PhysicalDrive0..63` (access 0), `IOCTL_STORAGE_QUERY_PROPERTY/StorageDeviceProperty` for vendor/product/serial/BusType/RemovableMedia, `IOCTL_DISK_GET_LENGTH_INFO` for size, and `IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS` per volume to map letters → disks. No WMI dependency.
6. **Volume handles**: issue `FSCTL_ALLOW_EXTENDED_DASD_IO` right after opening `\\.\X:` so the last sectors (NTFS/FAT backup boot sectors) are readable. Prefer imaging the *physical disk* over the volume when the user picks a whole device.
7. **Never dismount, lock only on request**: `FSCTL_LOCK_VOLUME` is optional (consistent snapshot, fails if files are open); `FSCTL_DISMOUNT_VOLUME` forcibly invalidates other apps' handles and is effectively a destructive act on a drive in use — not for a recovery tool's default path.
8. **Bad sectors**: any of ERROR_CRC(23)/ERROR_SECTOR_NOT_FOUND(27)/ERROR_IO_DEVICE(1117)/timeouts — treat all read failures as "range bad, log code, skip". Implement the ddrescue discipline: big reads first, skip on error, trim edges, scrape interiors, bounded retries, and a periodically-flushed mapfile for resume.
9. **Threading**: reads on failing hardware can block for tens of seconds; do device I/O off the UI/control thread with cancellation (`CancelIoEx`), and design for mid-image device disappearance (USB bridge resets) from day one.

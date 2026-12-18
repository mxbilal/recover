# B. Filesystem On-Disk Structures for Deleted-File Recovery

Research for the Rust recovery core. All structures below are **little-endian** unless
stated otherwise. Every field read from disk is untrusted input — see "Key takeaways
for our parser design" at the end.

Primary sources used (format documentation, not GPL source code):

- NTFS documentation: https://flatcap.github.io/linux-ntfs/ntfs/ (the "linux-ntfs" docs
  project — format documentation, freely citable)
- Microsoft NTFS boot sector reference (Windows 2000 resource kit, still accurate):
  https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-2000-server/cc976796(v=technet.10)
- Microsoft exFAT specification (published openly):
  https://learn.microsoft.com/en-us/windows/win32/fileio/exfat-specification
- Microsoft "FAT32 File System Specification" v1.03 ("fatgen103"), hosted copies:
  https://course.khoury.northeastern.edu/csg256/handouts/fat32_spec_1.03.pdf and
  https://www.cs.miami.edu/home/burt/learning/Csc521.071/docs/FatFormat.pdf
- Microsoft KB941961, change in `format` behavior (Vista+ full format writes zeros):
  https://learn.microsoft.com/en-us/troubleshoot/windows-server/backup-and-storage/format-command-not-write-zeros-to-disk
- Forensic background: Brian Carrier, *File System Forensic Analysis* (Addison-Wesley,
  2005) — the standard reference for all three filesystems; SANS forensics blog
  (https://sans.org/blog/fat-and-fat-directory-entries,
  https://sans.org/blog/rebuilding-fat-cluster-chains)

Anything I could not confirm against a source in this pass is marked `UNVERIFIED:`.

---

## B.1 NTFS

### B.1.1 Boot sector / BPB

Sector 0 of the volume (also backed up in the last sector of the volume). Fields we
need (verified against the Microsoft boot-sector reference above and the flatcap docs):

| Offset | Size | Field | Notes |
|-------:|-----:|-------|-------|
| 0x00 | 3 | Jump instruction | ignore |
| 0x03 | 8 | OEM ID | `"NTFS    "` — cheap filesystem-detection check |
| 0x0B | 2 | Bytes per sector | typically 512 or 4096; validate: power of two, 256..=4096 |
| 0x0D | 1 | Sectors per cluster | power of two. **Caveat:** values > 0x80 are interpreted as `1 << (256 - value)` on modern Windows for huge clusters (2MB clusters, Win10 1709+). UNVERIFIED: exact threshold encoding — treat values ≥ 0xF4 as `1 << -(i8)value` and values that are not a power of two as corrupt. |
| 0x10 | 3 | Reserved/zero | must be 0 on a valid NTFS BPB — good sanity check |
| 0x15 | 1 | Media descriptor | 0xF8 for fixed disk |
| 0x28 | 8 | Total sectors | u64. Volume size = (total sectors + 1) × bytes/sector (the +1 is the backup boot sector not counted in this field) |
| 0x30 | 8 | $MFT cluster number (LCN) | u64 — where the MFT starts |
| 0x38 | 8 | $MFTMirr cluster number | backup of the first 4 MFT records — use when $MFT's start is damaged |
| 0x40 | 1 | Clusters per MFT record | **signed byte.** Positive: count of clusters. Negative: record size = `1 << (-value)` bytes. The common value 0xF6 = −10 → 1024-byte records. |
| 0x44 | 1 | Clusters per index record | same signed encoding (offsets 0x41–0x43 and 0x45–0x47 are unused padding) |
| 0x48 | 8 | Volume serial number | |
| 0x1FE | 2 | Signature | 0xAA55 |

Sources: https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-2000-server/cc976796(v=technet.10),
https://flatcap.github.io/linux-ntfs/ntfs/files/boot.html

Derived values:

```text
cluster_size      = bytes_per_sector * sectors_per_cluster
mft_record_size   = if cpmr >= 0 { cpmr * cluster_size } else { 1 << (-cpmr) }   // cpmr: i8 at 0x40
mft_byte_offset   = mft_lcn * cluster_size
```

The MFT record size is almost always **1024 bytes** regardless of cluster size.
Validate `mft_record_size` is a power of two in 256..=4096 and that `mft_lcn *
cluster_size` lies inside the volume before seeking.

### B.1.2 Locating $MFT and reading it

The first 16 MFT records are the system files: record 0 is `$MFT` itself, 1 `$MFTMirr`,
2 `$LogFile`, 3 `$Volume`, 4 `$AttrDef`, 5 `.` (root directory), 6 `$Bitmap`, 7
`$Boot`, 8 `$BadClus`, 9 `$Secure`, 10 `$UpCase`, 11 `$Extend`.
(https://flatcap.github.io/linux-ntfs/ntfs/files/index.html)

Bootstrap sequence: read the first MFT record at `mft_lcn * cluster_size`, apply
fixups, parse its `$DATA` attribute's data runs — **those runs describe where the whole
MFT lives** (the MFT itself can be fragmented). Then iterate record-by-record through
those runs. Record N of the MFT = byte `N * mft_record_size` within the MFT's data
stream (not within the volume!).

If record 0 is unreadable, `$MFTMirr` (LCN at boot-sector offset 0x38) holds a copy of
the first 4 records — enough to re-bootstrap.

### B.1.3 FILE record header

(https://flatcap.github.io/linux-ntfs/ntfs/concepts/file_record.html)

| Offset | Size | Field | Notes |
|-------:|-----:|-------|-------|
| 0x00 | 4 | Signature | `"FILE"`. Damaged records often read `"BAAD"` (written by chkdsk). Anything else → skip record. |
| 0x04 | 2 | Update sequence array offset | offset of USN+USA within the record — **read this, never hardcode** (it moved between NTFS versions: 0x2A pre-XP, 0x30 on XP+) |
| 0x06 | 2 | Update sequence count | S = 1 + number of sectors in the record (USN word + one saved word per sector) |
| 0x08 | 8 | $LogFile sequence number (LSN) | |
| 0x10 | 2 | Sequence number | incremented each time the record is **reused**; part of file references — lets us detect stale parent links |
| 0x12 | 2 | Hard link count | |
| 0x14 | 2 | First attribute offset | start of the attribute list within the record |
| 0x16 | 2 | **Flags** | **0x01 = record in use; 0x02 = directory.** A record with valid `"FILE"` signature and bit 0x01 **clear** is a deleted file — this is the core of NTFS undelete. 0x04 = extension record (in $Extend), 0x08 = special index. |
| 0x18 | 4 | Real size of record | bytes actually used; must be ≤ allocated size |
| 0x1C | 4 | Allocated size of record | normally == mft_record_size |
| 0x20 | 8 | Base record reference | 0 for base records; non-zero means this is an extension record belonging to another file (see attribute lists, B.1.9) |
| 0x28 | 2 | Next attribute ID | |
| 0x2C | 4 | This record's number (XP+) | useful cross-check against the index we computed |

### B.1.4 Applying fixups (update sequence array) — mandatory before parsing

NTFS protects every multi-sector structure (FILE records, INDX buffers) against torn
writes: the **last two bytes of each 512-byte sector** of the structure are replaced on
disk by the Update Sequence Number (USN), and the original two bytes are saved in the
Update Sequence Array (USA).
(https://flatcap.github.io/linux-ntfs/ntfs/concepts/fixup.html)

Correct read procedure:

1. Read the whole record (`mft_record_size` bytes).
2. Check signature `"FILE"`.
3. Read `usa_offset` (header 0x04) and `usa_count` S (header 0x06). Bounds-check:
   `usa_offset + 2*S <= record_size`, and `S == record_size/512 + 1` (reject otherwise).
4. USN = u16 at `usa_offset`. USA = the following `S-1` u16 values.
5. For each sector i in 0..S-1: the u16 at byte `(i+1)*512 - 2` **must equal the USN**.
   If any does not match, the record suffered a torn write (or a bad/partially-read
   sector) — flag it as corrupt. For recovery we may still best-effort parse it, but
   mark everything from it as low confidence.
6. If they match, replace each of those u16s with `USA[i]`. Only now is the record's
   content valid — data-run bytes or filename characters can legitimately straddle a
   sector boundary's last two bytes.

The same procedure applies to `INDX` (directory index) buffers, with signature `"INDX"`.

**Why this matters for recovery:** skipping fixups "works" on most records and then
silently corrupts exactly the ones whose attributes cross a sector end — classic
source of undetected garbage output.

### B.1.5 Attribute headers (resident vs non-resident)

Attributes follow each other from the header's first-attribute offset; the list ends at
attribute type `0xFFFFFFFF`. Common header
(https://flatcap.github.io/linux-ntfs/ntfs/concepts/attribute_header.html):

| Offset | Size | Field |
|-------:|-----:|-------|
| 0x00 | 4 | Attribute type (0x10 $STANDARD_INFORMATION, 0x20 $ATTRIBUTE_LIST, 0x30 $FILE_NAME, 0x80 $DATA, 0x90 $INDEX_ROOT, 0xA0 $INDEX_ALLOCATION, …) |
| 0x04 | 4 | Length of attribute including header — **advance by this; validate ≥ 0x18 and 8-byte aligned, and that it doesn't run past the record's real size** |
| 0x08 | 1 | Non-resident flag: 0 = resident, 1 = non-resident |
| 0x09 | 1 | Name length N (UTF-16 code units; 0 = unnamed) |
| 0x0A | 2 | Name offset |
| 0x0C | 2 | Flags: 0x0001 compressed, 0x4000 encrypted, 0x8000 sparse |
| 0x0E | 2 | Attribute ID |

Resident continuation (attribute value stored inside the MFT record):

| Offset | Size | Field |
|-------:|-----:|-------|
| 0x10 | 4 | Value length L |
| 0x14 | 2 | Value offset (from attribute start) |
| 0x16 | 1 | Indexed flag |
| 0x17 | 1 | Padding |

Non-resident continuation (value stored in clusters, described by data runs):

| Offset | Size | Field |
|-------:|-----:|-------|
| 0x10 | 8 | Starting VCN |
| 0x18 | 8 | Last VCN |
| 0x20 | 2 | Data runs offset (from attribute start) |
| 0x22 | 2 | Compression unit size (as 2^n clusters; 0 = not compressed) |
| 0x24 | 4 | Padding |
| 0x28 | 8 | Allocated size (bytes, cluster multiple) |
| 0x30 | 8 | Real size (file size for $DATA) |
| 0x38 | 8 | Initialized size |

*Resident vs non-resident:* small values (a file's content under roughly ~700 bytes,
all $STANDARD_INFORMATION and $FILE_NAME attributes) live inside the 1KB MFT record
itself. That is a recovery gift: a small deleted file's **entire content survives in
its MFT record** and can be recovered even if its clusters were reused. Larger values
are non-resident and live in clusters located via data runs.

### B.1.6 $STANDARD_INFORMATION (0x10) — always resident

(https://flatcap.github.io/linux-ntfs/ntfs/attributes/standard_information.html)

Value layout (offsets within the attribute value):

| Offset | Size | Field |
|-------:|-----:|-------|
| 0x00 | 8 | Created time |
| 0x08 | 8 | Modified (data changed) time |
| 0x10 | 8 | MFT-record-changed time |
| 0x18 | 8 | Accessed time |
| 0x20 | 4 | DOS permissions / file attribute flags (0x01 read-only … 0x200 sparse, 0x400 reparse, 0x800 compressed, 0x4000 encrypted) |
| 0x24 | 4 | Max versions |
| 0x28 | 4 | Version |
| 0x2C | 4 | Class ID |
| 0x30 | 4 | Owner ID (Win2k+) |
| 0x34 | 4 | Security ID (Win2k+) |
| 0x38 | 8 | Quota charged (Win2k+) |
| 0x40 | 8 | USN (Win2k+) |

Attribute value is 48 bytes (NTFS 1.2) or 72 bytes (3.0+) — accept both.

Timestamps are Windows **FILETIME**: u64 count of 100-nanosecond intervals since
1601-01-01 UTC (standard Win32 definition; the flatcap page defers to it). These are
the timestamps the UI should show.

### B.1.7 $FILE_NAME (0x30) — always resident

(https://flatcap.github.io/linux-ntfs/ntfs/attributes/file_name.html)

| Offset | Size | Field |
|-------:|-----:|-------|
| 0x00 | 8 | **File reference to parent directory** |
| 0x08 | 8 | Created time |
| 0x10 | 8 | Modified time |
| 0x18 | 8 | MFT changed time |
| 0x20 | 8 | Accessed time |
| 0x28 | 8 | Allocated size |
| 0x30 | 8 | Real size |
| 0x38 | 4 | Flags (same values as SI; plus 0x10000000 directory) |
| 0x3C | 4 | EA / reparse info |
| 0x40 | 1 | Name length L in UTF-16 code units (max 255) |
| 0x41 | 1 | **Namespace**: 0 = POSIX, 1 = Win32, 2 = DOS (8.3), 3 = Win32 & DOS |
| 0x42 | 2·L | Name, UTF-16LE, not null-terminated |

A file typically has **two** $FILE_NAME attributes: a Win32 one (`Report.docx`) and a
DOS one (`REPORT~1.DOC`), or one combined Win32&DOS. **Prefer namespace 1 or 3; use 2
only if nothing else exists.**

*File references* (used in the parent field, in $ATTRIBUTE_LIST, and in index entries)
pack a 48-bit MFT record number (low 6 bytes) with a 16-bit sequence number (high 2
bytes): `record = ref & 0x0000_FFFF_FFFF_FFFF; seq = ref >> 48`.
(https://flatcap.github.io/linux-ntfs/ntfs/concepts/file_reference.html)

**Path reconstruction for deleted files:** walk parent references upward until record 5
(the root). At each hop, check the parent record's sequence number against the
reference's sequence number — if they differ, the parent record was reused since our
file was deleted, so the path above that point is unreliable: emit
`<unknown>/.../name` and lower confidence. Also guard against reference cycles
(cap depth, e.g. 64 — corrupt/malicious records can self-reference).

Note the $FILE_NAME timestamps are only updated on rename/move, so SI timestamps are
the authoritative ones (this divergence is itself a well-known forensic signal).

### B.1.8 $DATA (0x80) and data runs

- **Resident $DATA**: the file content is the attribute value itself — copy it out,
  done. Zero-length files have a resident $DATA of length 0.
- **Non-resident $DATA**: content lives in clusters described by a *run list* starting
  at the attribute's data-runs offset. `Real size` is the logical file size; read
  `min(real_size, …)` bytes from the mapped clusters, and treat anything between
  `initialized size` and `real size` as zeros.
- Named streams: a record can carry several $DATA attributes; the unnamed one is the
  main content, named ones are ADS (`file.txt:secret`). We recover the unnamed stream
  by default and can list ADS as extras.

**Run-list encoding** (https://flatcap.github.io/linux-ntfs/ntfs/concepts/data_runs.html):

Each run is: one header byte, then a length field, then an offset field.

- Header low nibble = size in bytes of the **length** field (unsigned).
- Header high nibble = size in bytes of the **offset** field (**signed**, little-endian).
- The offset is the LCN delta **relative to the previous run's starting LCN** (first
  run relative to 0).
- Offset-size 0 (header `0x0l`) = **sparse run**: that many VCNs with no clusters on
  disk — read as zeros.
- Header byte `0x00` terminates the list.
- Nibble values must each be ≤ 8; reject anything larger. Reject runs whose fields run
  past the attribute end.

**Worked example** — `21 18 34 56 00` (from the flatcap data-runs page):

```text
Byte 0: header 0x21
        low nibble  1 → length field is 1 byte
        high nibble 2 → offset field is 2 bytes (signed)
Byte 1: length = 0x18 = 24 clusters
Bytes 2-3: offset = 34 56 (LE) = 0x5634; first run, so relative to LCN 0
        → run 1 starts at LCN 0x5634 = 22068, length 24 clusters
Byte 4: 0x00 → end of run list

With 4KB clusters: the file's data is bytes 22068*4096 .. +24*4096 of the volume.
```

A fragmented example from the same page — `11 30 60 21 10 00 01 11 20 E0 00`:

```text
Run 1: hdr 0x11 → len 1B, off 1B(signed).  len=0x30, off=0x60        → LCN 0x60,  48 clusters
Run 2: hdr 0x21 → len 1B, off 2B.          len=0x10, off=0x0100      → LCN 0x60+0x100 = 0x160, 16 clusters
Run 3: hdr 0x11 → len 1B, off 1B.          len=0x20, off=0xE0 = −0x20 → LCN 0x160−0x20 = 0x140, 32 clusters
0x00 terminator.  (Run 3 lies BEFORE run 2 on disk — negative deltas are normal.)
```

Sign-extension rule: the offset field is interpreted as a two's-complement integer of
exactly its nibble-specified width (so byte `0xE0` as a 1-byte offset = −32).

Compression (flag 0x0001): data is stored in 16-cluster compression units; a unit that
compressed is stored as fewer clusters followed by a sparse run padding it to 16, and
the stored clusters hold LZNT1-compressed data. Phase-1 scope decision: detect the
flag, recover the raw mapped clusters, and mark the file "compressed — needs LZNT1
decode" rather than silently writing garbage. (LZNT1 is documented in MS-XCA /
[MS-XCA] section on LZNT1: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-xca/)

### B.1.9 What happens on delete; $Bitmap; attribute lists

**On delete** (Carrier ch. 11–13; flatcap concepts):

1. The FILE record's flags at 0x16 get bit 0x01 **cleared**. The record — header,
   attributes, resident data, run lists — is otherwise **left intact** until the record
   is reused for a new file. The sequence number is incremented on reuse, not on delete.
2. The record's bit in **$MFT's own $Bitmap attribute** (which tracks MFT record
   allocation) is cleared.
3. The file's clusters are freed in **$Bitmap** (MFT record 6), whose unnamed $DATA is
   one bit per cluster of the volume (bit set = allocated). The cluster *contents* are
   not wiped.
4. The file's index entry is removed from the parent directory's $INDEX_ROOT /
   $INDEX_ALLOCATION B-tree (though stale copies often linger in INDX slack — a bonus
   source, out of scope for v1).

So NTFS undelete = scan every MFT record; those with `"FILE"` signature and in-use bit
clear are deleted files with (usually) complete metadata and run lists. Recovery
quality check: for each run, test the clusters against the current $Bitmap — clusters
that are re-allocated to live files have likely been overwritten → lower the
confidence score for that file.

**$ATTRIBUTE_LIST (0x20):** when a file's attributes don't fit in one 1KB record
(heavily fragmented files whose run list grows too big, or files with many streams),
NTFS allocates extension FILE records and puts an $ATTRIBUTE_LIST in the base record.
Each list entry: type (u32), entry length (u16), name length/offset, starting VCN
(u64), file reference of the record holding that attribute (u64), attribute ID.
(https://flatcap.github.io/linux-ntfs/ntfs/attributes/attribute_list.html)
The list itself can be non-resident. For recovery: a big file's $DATA may be split
across several extension records as multiple $DATA attributes with increasing starting
VCNs — concatenate their run lists in VCN order. Extension records have the base
record's reference at header offset 0x20, so even if the base is gone we can group
orphaned extension records by base reference. $ATTRIBUTE_LIST parsing is required for
correct recovery of large fragmented files; without it we'd silently truncate them.

---

## B.2 FAT32

Source: Microsoft FAT32 File System Specification v1.03 (fatgen103) — hosted copies
linked at top. Field names below are the spec's.

### B.2.1 BPB fields we need (sector 0 of the volume)

| Offset | Size | Field | Notes |
|-------:|-----:|-------|-------|
| 0x0B | 2 | BPB_BytsPerSec | 512/1024/2048/4096 only |
| 0x0D | 1 | BPB_SecPerClus | power of two, 1..128 |
| 0x0E | 2 | BPB_RsvdSecCnt | sectors before the first FAT (typ. 32 on FAT32) |
| 0x10 | 1 | BPB_NumFATs | almost always 2 |
| 0x11 | 2 | BPB_RootEntCnt | **must be 0 on FAT32** (root is a cluster chain) |
| 0x13 | 2 | BPB_TotSec16 | 0 on FAT32 |
| 0x16 | 2 | BPB_FATSz16 | 0 on FAT32 |
| 0x20 | 4 | BPB_TotSec32 | total sectors |
| 0x24 | 4 | BPB_FATSz32 | sectors per FAT |
| 0x28 | 2 | BPB_ExtFlags | mirroring; bit 7 set → only FAT number in bits 0–3 is active |
| 0x2C | 4 | BPB_RootClus | first cluster of root directory, usually 2 |
| 0x30 | 2 | BPB_FSInfo | FSInfo sector number, usually 1 |
| 0x32 | 2 | BPB_BkBootSec | backup boot sector, usually 6 — useful when sector 0 is damaged |

Derived geometry (per fatgen103):

```text
FirstDataSector = BPB_RsvdSecCnt + BPB_NumFATs * BPB_FATSz32
FirstSectorOfCluster(N) = FirstDataSector + (N - 2) * BPB_SecPerClus   // clusters start at 2
CountOfClusters = (TotSec32 - FirstDataSector) / SecPerClus
FAT32 entry for cluster N: u32 at byte offset N*4 within the FAT, masked with 0x0FFFFFFF
   (top 4 bits are reserved and must be preserved/ignored)
Chain terminator ≥ 0x0FFFFFF8; bad cluster 0x0FFFFFF7; 0 = free
```

Determining FAT type is **by cluster count only** (fatgen103): < 4085 → FAT12,
< 65525 → FAT16, else FAT32. Never trust the BS_FilSysType string.

### B.2.2 Short (8.3) directory entry — 32 bytes

| Offset | Size | Field | Notes |
|-------:|-----:|-------|-------|
| 0x00 | 11 | DIR_Name | 8+3, space-padded, OEM charset. **First byte 0xE5 = deleted entry; 0x00 = free and no entries follow; 0x05 means real first char is 0xE5 (Kanji)** |
| 0x0B | 1 | DIR_Attr | 0x01 RO, 0x02 hidden, 0x04 system, 0x08 volume label, 0x10 directory, 0x20 archive. **0x0F = long-name entry** |
| 0x0C | 1 | DIR_NTRes | lowercase hints (Windows NT) |
| 0x0D | 1 | DIR_CrtTimeTenth | creation time, 10ms units 0–199 |
| 0x0E | 2 | DIR_CrtTime | DOS time (2s resolution: bits 0–4 secs/2, 5–10 min, 11–15 hours) |
| 0x10 | 2 | DIR_CrtDate | DOS date (bits 0–4 day, 5–8 month, 9–15 year−1980) |
| 0x12 | 2 | DIR_LstAccDate | |
| **0x14** | 2 | **DIR_FstClusHI** | high 16 bits of first cluster (FAT32 only) |
| 0x16 | 2 | DIR_WrtTime | |
| 0x18 | 2 | DIR_WrtDate | |
| **0x1A** | 2 | **DIR_FstClusLO** | low 16 bits of first cluster |
| **0x1C** | 4 | **DIR_FileSize** | bytes; 0 for directories |

First cluster = `(DIR_FstClusHI << 16) | DIR_FstClusLO`.

### B.2.3 Long file name (LFN) entries

LFN entries are fake 8.3 entries with DIR_Attr = 0x0F (`ATTR_LONG_NAME` =
RO|hidden|system|volume-label — invisible to old DOS). They precede their short entry
**in reverse order** (last chunk first). Layout (fatgen103):

| Offset | Size | Field |
|-------:|-----:|-------|
| 0x00 | 1 | LDIR_Ord: sequence number 1..20; **bit 0x40 set on the last (first-on-disk) entry**; 0xE5 if deleted |
| 0x01 | 10 | LDIR_Name1: UTF-16 chars 1–5 |
| 0x0B | 1 | LDIR_Attr = 0x0F |
| 0x0C | 1 | LDIR_Type = 0 |
| 0x0D | 1 | **LDIR_Chksum** — checksum of the 11-byte short name |
| 0x0E | 12 | LDIR_Name2: chars 6–11 |
| 0x1A | 2 | LDIR_FstClusLO = 0 |
| 0x1C | 4 | LDIR_Name3: chars 12–13 |

Checksum (from fatgen103, verbatim algorithm): over the 11 bytes of the short name,
`sum = ((sum & 1) ? 0x80 : 0) + (sum >> 1) + name[i]` (u8 arithmetic). When
undeleting, validate each LFN entry's checksum against the short entry that follows;
mismatches mean the LFN chunks belong to some *other* (older) entry that happened to
occupy those slots — a very common false-association trap in FAT recovery.
Name is terminated by 0x0000 and padded with 0xFFFF.

### B.2.4 What delete does on FAT32 — and the recovery consequences

Verified behavior (SANS FAT forensics posts; Carrier ch. 9–10; Wikipedia "Undelete"
notes the high-word quirk):

1. The **first byte of the short entry is overwritten with 0xE5**. The other 31 bytes —
   attributes, timestamps, DIR_FstClusLO, DIR_FileSize — survive. The first character
   of the name is lost (we can often guess it from the LFN).
2. Each **LFN entry of the set also gets its first byte (LDIR_Ord) set to 0xE5**, but
   the name characters survive, so the long name is usually recoverable (minus
   ordering info — reassemble by on-disk order and checksum match).
3. The **FAT chain is zeroed**: every FAT entry of the file's chain is set to 0 (free).
   Confirmed by SANS ("rebuilding fat cluster chains",
   https://sans.org/blog/rebuilding-fat-cluster-chains) and forensic literature. This
   is the defining limitation of FAT undelete: *we know where the file starts and how
   long it is, but not where its fragments are.*
4. **Windows NT–family quirk: DIR_FstClusHI is zeroed on delete.** On volumes with
   more than 65536 clusters (> ~2GB with 32KB clusters, i.e. most FAT32 volumes), the
   surviving DIR_FstClusLO is only the low 16 bits of the start cluster.
   Confirmed in Wikipedia's Undelete article ("the lower 16 bits are retained… the
   high bits are zeroed"; many naive tools get this wrong) and discussed in forensic
   forums (https://www.forensicfocus.com/forums/general/fat-recovering-from-deleted-file/).
   UNVERIFIED: whether *every* Windows version zeroes it (some third-party drivers
   don't). Treat the high word as untrustworthy whenever the entry is deleted.

Recovery strategy that follows from 3 + 4:

- Compute cluster count = `ceil(DIR_FileSize / cluster_size)`.
- **Assume contiguous allocation** starting at the first cluster (PhotoRec/TestDisk
  and commercial tools all do this; most files, especially on flash media written
  once, are contiguous). Flag the result as heuristic, not certain.
- Compensate for the zeroed high word: candidate starts are
  `lo`, `lo + 0x10000`, `lo + 0x20000`, … up to CountOfClusters. Disambiguate by
  (a) which candidates are currently free in the FAT, (b) which candidate's first
  cluster content matches the file's extension signature (JPEG SOI, PK zip header…),
  (c) proximity to the parent directory's own cluster. Score, don't guess silently.
- Skip clusters that the FAT currently marks allocated (they belong to newer live
  files) — optional "smart" mode; pure contiguous mode is the baseline.
- Cross-check: if the run would pass the end of the data area, the entry is stale or
  corrupt — reject.

Directory entries of deleted *subdirectories* also survive; walking deleted directory
clusters (if still intact and findable, since a directory's size field is 0 we only
know its first cluster) recursively yields deleted trees.

### B.2.5 FSInfo (sector 1)

Signatures 0x41615252 @0 and 0x61417272 @484; free-cluster count @488 and
next-free hint @492 are advisory only — never trust them for anything load-bearing.

---

## B.3 exFAT

Source: Microsoft exFAT specification,
https://learn.microsoft.com/en-us/windows/win32/fileio/exfat-specification (all tables
verified against the published spec).

### B.3.1 Boot sector (sector 0, 512+ bytes; backup copy at sector 12)

No classic BPB. Fields we need (spec Table 4; offsets in bytes):

| Offset | Size | Field | Notes |
|-------:|-----:|-------|-------|
| 0x03 | 8 | FileSystemName | `"EXFAT   "` |
| 0x40 | 8 | PartitionOffset | |
| 0x48 | 8 | VolumeLength | in sectors |
| 0x50 | 4 | FatOffset | sector of first FAT |
| 0x54 | 4 | FatLength | sectors per FAT |
| 0x58 | 4 | ClusterHeapOffset | sector where cluster 2 begins |
| 0x5C | 4 | ClusterCount | clusters in the heap |
| 0x60 | 4 | FirstClusterOfRootDirectory | |
| 0x6C | 1 | BytesPerSectorShift | log2; valid 9–12 (512–4096) |
| 0x6D | 1 | SectorsPerClusterShift | log2; valid 0 .. 25−BytesPerSectorShift (max 32MB clusters) |
| 0x6E | 1 | NumberOfFats | 1 (2 only for TexFAT) |

`SectorOfCluster(N) = ClusterHeapOffset + (N - 2) << SectorsPerClusterShift`.
Sectors 0–11 form the main boot region with a checksum sector at 11; the backup boot
region at 12–23 is our fallback when sector 0 is damaged.

Crucial difference from FAT32: **the FAT is not the allocation map.** Allocation state
lives in the **Allocation Bitmap** (a file in the root directory, entry type 0x81,
Table from spec §7.1: FirstCluster @20, DataLength @24; bit 0 of byte 0 = cluster 2,
1 = allocated). The FAT is only consulted for files whose clusters are *not*
contiguous. The **Up-case Table** (entry 0x82, §7.2) maps lowercase→uppercase for name
hashing; its recommended checksum is 0xE619D30D.

### B.3.2 Directory entry sets

Every file/directory is a **set** of consecutive 32-byte entries in its parent
directory (spec §6–7):

```text
0x85 File entry          (exactly 1)
0xC0 Stream Extension    (exactly 1, must immediately follow 0x85)
0xC1 File Name entries   (1–17, immediately after 0xC0, 15 UTF-16 chars each)
```

**EntryType byte** (spec Table 15): bits 0–4 TypeCode, bit 5 TypeImportance, bit 6
TypeCategory, **bit 7 = InUse**. Values 0x01–0x7F are unused ("deleted") entries;
**0x00 = end-of-directory marker** (no valid entries after it); 0x81–0xFF are in-use.

**Deletion clears bit 7** of each entry in the set: 0x85→0x05, 0xC0→0x40, 0xC1→0x41.
Everything else in the 32 bytes — name, timestamps, first cluster, lengths, flags —
**survives intact**. (Spec §6.1: "To mark a directory entry as unused, implementations
shall set the entry's InUse field to 0.")

**File entry 0x85** (spec Table 27):

| Offset | Size | Field |
|-------:|-----:|-------|
| 0 | 1 | EntryType |
| 1 | 1 | SecondaryCount (entries following in the set: stream + name entries) |
| 2 | 2 | SetChecksum (u16 over all entries of the set, skipping the checksum bytes themselves) |
| 4 | 2 | FileAttributes (bit 0 RO, 1 hidden, 2 system, **4 directory**, 5 archive) |
| 8 | 4 | CreateTimestamp (DOS-style packed local time: 2s resolution) |
| 12 | 4 | LastModifiedTimestamp |
| 16 | 4 | LastAccessedTimestamp |
| 20 | 1 | Create10msIncrement (0–199) |
| 21 | 1 | LastModified10msIncrement |
| 22 | 1 | CreateUtcOffset (signed, 15-min units, bit 7 = valid) |
| 23 | 1 | LastModifiedUtcOffset |
| 24 | 1 | LastAccessedUtcOffset |

**Stream Extension 0xC0** (spec Table 33):

| Offset | Size | Field |
|-------:|-----:|-------|
| 0 | 1 | EntryType |
| 1 | 1 | **GeneralSecondaryFlags: bit 0 AllocationPossible (=1 here), bit 1 NoFatChain** |
| 3 | 1 | NameLength (1–255, UTF-16 units) |
| 4 | 2 | NameHash (of the up-cased name; spec gives the exact rotate-add hash) |
| 8 | 8 | **ValidDataLength** (bytes actually written; data beyond it is undefined) |
| 20 | 4 | **FirstCluster** |
| 24 | 8 | **DataLength** (allocated logical size) |

**File Name 0xC1** (spec Table 34): offset 2, 30 bytes = 15 UTF-16LE characters;
unused tail padded with 0x0000. Concatenate across entries, take `NameLength` chars.

**NoFatChain = 1 means the file's clusters are one contiguous run** starting at
FirstCluster, spanning `ceil(DataLength / cluster_size)` clusters; the FAT entries for
them are invalid and must not be read (spec §6.4.2.2: "the corresponding FAT entries
for the clusters are invalid and implementations shall not interpret them").
NoFatChain = 0 means follow the FAT chain from FirstCluster (FAT32-style u32 entries;
terminator 0xFFFFFFFF).

### B.3.3 Is deleted-file recovery realistic on exFAT? — Yes, often better than FAT32

1. **Metadata survives better.** Delete only clears the top bit of each entry type
   byte; unlike FAT32, the **full long name survives** (no 0xE5 over the first name
   byte), as do the first cluster (all 32 bits — no high-word loss), DataLength,
   ValidDataLength, and all timestamps. We even keep SetChecksum to validate that the
   set is internally consistent and not a half-overwritten remnant.
2. **NoFatChain tells us the file was contiguous.** Windows sets NoFatChain=1 whenever
   it can allocate contiguously, which on flash media (exFAT's main habitat: SD cards,
   large USB sticks) is the common case — especially for camera/video files written
   sequentially. For such a file, recovery is exact: FirstCluster +
   ceil(DataLength/cluster_size) clusters, no guessing at all. This beats FAT32, where
   the chain information is always destroyed and contiguity is only an assumption.
3. The weak case: NoFatChain=0 (fragmented file). UNVERIFIED (behavior varies by
   driver): whether Windows zeroes the FAT chain on exFAT delete. The spec does not
   require clearing FAT entries on delete, only updating the allocation bitmap, so
   stale chains *may* survive and be followable; our parser should try the FAT chain,
   validate every link (2 ≤ N < ClusterCount+2, no cycles, length consistent with
   DataLength), and fall back to the contiguous assumption if the chain is dead.
4. Cross-check against the **allocation bitmap**: clusters of a deleted file should be
   marked free; any that are re-allocated have likely been overwritten → reduce the
   file's confidence score.

Caveat: an entry set whose 0x85 entry was reused but whose 0xC1 entries linger (or
vice versa) is a torn remnant; require type sequence (0x05, then 0x40, then 0x41s),
SecondaryCount consistency, and tolerate SetChecksum mismatch only with a confidence
penalty (the checksum was computed when the set was live; clearing InUse bits changes
byte 0 of each entry, so the stored checksum will NOT match the deleted set —
recompute it as if the InUse bits were set to verify).

---

## B.4 What survives delete / quick format / full format

| | After delete | After quick format | After full format |
|---|---|---|---|
| **NTFS** | MFT record fully intact (name, path refs, timestamps, run lists, resident data) with in-use flag cleared; clusters freed in $Bitmap but contents untouched; directory index entry removed (remnants in INDX slack). **Recovery: excellent** — metadata-driven undelete with names, paths, exact runs. | New (small) $MFT, $Bitmap, $Boot etc. are written in place: the first records of the old MFT and anything sharing those clusters are **overwritten**, but the *bulk* of the old MFT usually survives at its old LCN, as does nearly all file data. Recovery: scan for orphaned `"FILE"` records across the whole volume (signature scan), rebuild from those; else carve. | Vista and later: `format` **writes zeros over every sector of the partition** (KB941961, link at top; XP and earlier only scanned for bad sectors). Nothing is recoverable by reading the device — neither metadata nor carving. Only hardware/firmware-level tricks (out of scope) or pre-Vista systems offer hope. SSDs: TRIM makes even quick-formatted space return zeros shortly after. |
| **FAT32** | Dir entry survives minus first name byte (0xE5) and **minus DIR_FstClusHI** (zeroed); LFN entries survive minus sequence bytes; file size, timestamps, low 16 bits of start cluster survive. **FAT chain zeroed** → fragmentation info lost. Data untouched. Recovery: good for contiguous files, heuristic otherwise. | Both FATs and the root-directory cluster are zeroed/rewritten; subdirectory clusters deeper in the data area usually survive and can be found by scanning for directory-entry patterns ("." / ".." entries), reconnecting orphaned trees. File data untouched. Recovery: moderate — orphan-directory scan plus carving. | Same as NTFS: Vista+ zero-fills the partition → nothing recoverable at our level. |
| **exFAT** | Entry set survives completely except the InUse bit of each entry type byte (0x85→0x05 …): full name, all 32 bits of first cluster, exact sizes, timestamps. NoFatChain=1 files are perfectly mapped. Bitmap bits freed; FAT chain fate driver-dependent (see B.3.3). **Recovery: excellent for contiguous files.** | New boot region, bitmap, up-case table and empty root are written; old root-directory clusters are typically lost, but subdirectory clusters and data survive. Recovery: orphan directory-set scan (look for 0x85/0xC0/0xC1 sequences in free space) plus carving. | Same: Vista+ zero-fill → unrecoverable by software. |

Notes:

- "Quick format on NTFS creates a new small $MFT overwriting early records" — the new
  volume's metadata files land at fixed/early LCNs, destroying whatever was there; the
  old MFT's later extents frequently survive. This is the standard forensic result
  reported for TestDisk/PhotoRec-class tools; UNVERIFIED: exact set of clusters
  overwritten varies with volume size and format parameters — never promise recovery
  of specific files after a format.
- Full format pre-Vista (XP): metadata structures rewritten + read-scan for bad
  sectors; data area largely intact, so carving worked. The Vista change (KB941961) is
  why "I full-formatted it" now usually means game over, and the tool's UI must say so
  honestly instead of selling hope.
- A format that *changes filesystem type* (FAT32 → NTFS quick) overwrites different
  regions; the old filesystem's structures away from the new metadata zones often
  survive — worth scanning for both old and new layouts.

---

## Key takeaways for our parser design

1. **Every field is untrusted.** Validate before use: bytes/sector ∈ {512..4096, power
   of 2}; sectors/cluster power of 2; every LCN/cluster number bounds-checked against
   volume size (`2 ≤ N < CountOfClusters+2` on FAT/exFAT, `LCN < total_clusters` on
   NTFS); sizes checked against `DataLength`/real-size; attribute/entry lengths
   checked against their container before advancing. A malformed length must produce
   an error, never a panic or an OOM.
2. **Apply NTFS fixups before parsing anything, using the header's own USA
   offset/count** — never hardcode 0x30 — and treat a fixup mismatch as "record torn:
   parse best-effort, flag low confidence."
3. **Cap everything:** name length ≤ 255 (NTFS/exFAT) or 11+13·20 (FAT LFN), run-list
   iteration capped by attribute length, path-walk depth ≤ 64 with cycle detection,
   total clusters per file ≤ volume cluster count, exFAT SecondaryCount ≤ 18.
   Corrupt-or-malicious structures loop and self-reference; our iterators must be
   fuel-limited.
4. **Signed fields are the classic bug sources:** clusters-per-MFT-record (i8), data
   run offsets (variable-width two's complement). Centralize "read signed int of n
   bytes" in one tested helper.
5. **Deleted ≠ intact.** Always cross-check a deleted file's clusters against the live
   allocation map ($Bitmap / FAT / exFAT bitmap) and emit a per-file confidence:
   resident-data or NoFatChain-contiguous = high; freed-and-unallocated clusters =
   medium; partially re-allocated = low; fixup/checksum failures lower it further.
6. **Prefer metadata recovery, fall back to carving.** Metadata gives names, paths,
   timestamps and exact extents; carving is the last resort for formatted volumes —
   and after a Vista+ full format or SSD TRIM, tell the user the truth: it's gone.
7. **Timestamps differ per filesystem:** NTFS FILETIME (100ns since 1601, UTC); FAT
   DOS date/time (2s resolution, local, no zone); exFAT DOS-style + 10ms increment +
   explicit UTC offset byte. Normalize all three to UTC where possible and mark
   zone-unknown FAT times as such.
8. **Keep parsers pure over `&[u8]`** (no I/O inside), so the same code runs on live
   devices, image files, and fuzz inputs; fuzz each parser (cargo-fuzz) with the
   corpus seeded from our synthetic test images.

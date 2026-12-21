// Typed bridge to the Rust backend. The GUI never touches devices itself:
// every operation goes through recover-core, which enforces read-only
// access to sources and never writes to the drive being recovered from.

import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";

export type Source =
  | { kind: "image"; path: string }
  | { kind: "device"; index: number }
  | { kind: "volume"; letter: string };

export interface Drive {
  index: number;
  path: string;
  vendor: string | null;
  model: string | null;
  serial: string | null;
  bus_name: string;
  removable: boolean;
  size_bytes: number | null;
  size_display: string | null;
  bytes_per_sector: number | null;
  volumes: string[];
}

export interface DriveList {
  disks: Drive[];
  access_denied: number;
  elevated: boolean;
}

export interface ScanVolume {
  index: number;
  offset_bytes: number;
  size_bytes: number;
  fs: string;
  fs_name: string;
  table_type: string;
  label: string | null;
}

export interface ScanReport {
  source_size: number;
  table: string;
  volumes: ScanVolume[];
  warnings: string[];
}

export type Confidence =
  | "resident"
  | "good"
  | "partly_overwritten"
  | "unknown";

export interface FileEntry {
  id: number;
  deleted: boolean;
  is_dir: boolean;
  name: string;
  path: string;
  size: number;
  created: number;
  modified: number;
  confidence: Confidence;
  overwritten_pct: number;
  notes: string[];
}

export interface FileList {
  fs_name: string;
  files: FileEntry[];
}

export type Verdict = "valid" | "suspect" | "corrupt";

export interface RestoredFile {
  file: string;
  original_path: string;
  id: number;
  ok: boolean;
  error: string | null;
  len: number;
  blake3: string;
  verdict: Verdict | null;
  reasons: string[];
}

export interface ImageProgress {
  phase: "copying" | "scraping" | "retrying";
  pos: number;
  total: number;
  rescued: number;
  bad: number;
}

export interface ImageSummary {
  rescued: number;
  bad: number;
  remaining: number;
  interrupted: boolean;
  total: number;
  out: string;
}

export interface CarveFormat {
  format: string;
  count: number;
  bytes: number;
}

export interface CarveSummary {
  files: number;
  bytes: number;
  by_format: CarveFormat[];
  valid: number;
  suspect: number;
  corrupt: number;
  interrupted: boolean;
  out: string;
}

export interface CarveFound {
  file: string;
  format: string;
  len: number;
  count: number;
  bytes: number;
}

export const listDrives = () => invoke<DriveList>("list_drives");

/** Image a whole disk (index) or a single partition (letter). */
export const imageDevice = (
  target: { index?: number; letter?: string },
  out: string,
) =>
  invoke<ImageSummary>("image_device", {
    index: target.index ?? null,
    letter: target.letter ?? null,
    out,
  });

export const cancelImage = () => invoke<void>("cancel_image");

export const carveSource = (source: Source, out: string) =>
  invoke<CarveSummary>("carve_source", { source, out });

export const cancelCarve = () => invoke<void>("cancel_carve");

export const onCarveProgress = (
  handler: (p: { pos: number; total: number }) => void,
): Promise<UnlistenFn> =>
  listen<{ pos: number; total: number }>("carve-progress", (e) => handler(e.payload));

export const onCarveFound = (
  handler: (f: CarveFound) => void,
): Promise<UnlistenFn> => listen<CarveFound>("carve-found", (e) => handler(e.payload));

export const relaunchElevated = () => invoke<void>("relaunch_elevated");

export const openFolder = (path: string) => invoke<void>("open_folder", { path });

export const onImageProgress = (
  handler: (p: ImageProgress) => void,
): Promise<UnlistenFn> => listen<ImageProgress>("image-progress", (e) => handler(e.payload));

export const onImageLog = (
  handler: (line: string) => void,
): Promise<UnlistenFn> => listen<string>("image-log", (e) => handler(e.payload));

export const scanSource = (source: Source) =>
  invoke<ScanReport>("scan_source", { source });

export const listFiles = (source: Source, volume: number | null) =>
  invoke<FileList>("list_recoverable", { source, volume });

export interface Preview {
  base64: string;
  len: number;
  truncated: boolean;
}

export const previewFile = (source: Source, volume: number | null, id: number) =>
  invoke<Preview>("preview_file", { source, volume, id });

export const restoreFiles = (
  source: Source,
  volume: number | null,
  ids: number[],
  dest: string,
) => invoke<RestoredFile[]>("restore_files", { source, volume, ids, dest });

export const onProgress = (
  event: string,
  handler: (payload: [number, number]) => void,
): Promise<UnlistenFn> => listen<[number, number]>(event, (e) => handler(e.payload));

export function formatSize(n: number | null): string {
  if (n === null || n === undefined) return "?";
  if (n === 0) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  let v = n;
  while (v >= 1000 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return i === 0 ? `${v} B` : `${v.toFixed(1)} ${units[i]}`;
}

// FILETIME (100ns ticks since 1601-01-01) -> display string.
export function formatTime(ft: number): string {
  if (!ft) return "—";
  const ms = ft / 10_000 - 11_644_473_600_000;
  if (ms <= 0) return "—";
  const d = new Date(ms);
  return d.toLocaleDateString() + " " + d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
}

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { open, save } from "@tauri-apps/plugin-dialog";
import {
  Drive,
  DriveList,
  FileEntry,
  ImageProgress,
  RestoredFile,
  ScanReport,
  Source,
  cancelImage,
  formatSize,
  formatTime,
  imageDevice,
  listDrives,
  listFiles,
  onImageLog,
  onImageProgress,
  onProgress,
  openFolder,
  relaunchElevated,
  restoreFiles,
  scanSource,
} from "./api";

/* Brand mark: a disk platter with data escaping — same masked-cutout
   language as the manzar mark. */
function Logo({ size = 22 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 64 64" fill="none">
      <defs>
        <mask id="rmark">
          <rect width="64" height="64" fill="#fff" />
          <circle cx="30" cy="34" r="8.5" fill="#000" />
          <path d="M30 34 L52 2 L66 20 Z" fill="#000" />
        </mask>
      </defs>
      <circle cx="30" cy="34" r="26" fill="currentColor" mask="url(#rmark)" />
      <path d="M44 20 L58 4 L60 22 Z" fill="currentColor" />
    </svg>
  );
}

const FS_SUPPORTED = ["ntfs", "fat32", "exfat"];

type Screen =
  | { name: "sources" }
  | { name: "imaging"; drive: Drive; out: string }
  | { name: "volumes"; source: Source; label: string; report: ScanReport }
  | {
      name: "files";
      source: Source;
      label: string;
      volume: number | null;
      prev?: Screen;
    };

export default function App() {
  const [screen, setScreen] = useState<Screen>({ name: "sources" });
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const openSource = useCallback(async (source: Source, label: string) => {
    setError(null);
    setBusy(true);
    try {
      const report = await scanSource(source);
      const usable = report.volumes.filter((v) => FS_SUPPORTED.includes(v.fs));
      if (usable.length === 1) {
        setScreen({ name: "files", source, label, volume: usable[0].index });
      } else {
        setScreen({ name: "volumes", source, label, report });
      }
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  }, []);

  const stepNo =
    screen.name === "sources" ? 1 : screen.name === "files" ? 3 : 2;

  const goBack = () => {
    if (screen.name === "files" && screen.prev) setScreen(screen.prev);
    else setScreen({ name: "sources" });
  };

  return (
    <div className="app">
      <header className="topbar">
        <div
          className="brand"
          onClick={() => setScreen({ name: "sources" })}
          title="Start over"
        >
          <span style={{ color: "var(--accent)" }}>
            <Logo />
          </span>
          Recover
        </div>
        {screen.name !== "sources" && screen.name !== "imaging" && (
          <button className="ghost" onClick={goBack}>
            ← Back
          </button>
        )}
        <nav className="steps">
          {["Choose drive", "Scan", "Recover"].map((label, i) => (
            <span key={label} style={{ display: "contents" }}>
              {i > 0 && <span className="step-sep">›</span>}
              <span
                className={
                  "step" +
                  (stepNo === i + 1 ? " on" : stepNo > i + 1 ? " done" : "")
                }
              >
                {stepNo > i + 1 ? "✓ " : ""}
                {label}
              </span>
            </span>
          ))}
        </nav>
      </header>

      {error && (
        <div className="banner error" style={{ margin: "14px 30px 0" }}>
          <span className="grow">{error}</span>
          <button className="ghost" onClick={() => setError(null)}>
            dismiss
          </button>
        </div>
      )}

      {screen.name === "sources" && (
        <SourcesScreen
          onOpen={openSource}
          onImage={(drive, out) => setScreen({ name: "imaging", drive, out })}
          setError={setError}
          busy={busy}
        />
      )}
      {screen.name === "imaging" && (
        <ImagingScreen
          drive={screen.drive}
          out={screen.out}
          onDone={(img) => openSource({ kind: "image", path: img }, imgName(img))}
          onAbort={() => setScreen({ name: "sources" })}
        />
      )}
      {screen.name === "volumes" && (
        <VolumesScreen
          report={screen.report}
          onPick={(v) =>
            setScreen({
              name: "files",
              source: screen.source,
              label: screen.label,
              volume: v,
              prev: screen,
            })
          }
        />
      )}
      {screen.name === "files" && (
        <FilesScreen
          source={screen.source}
          volume={screen.volume}
          setError={setError}
        />
      )}
    </div>
  );
}

const imgName = (p: string) => p.split(/[\\/]/).pop() ?? p;

/* ───────────────────────── sources ───────────────────────── */

function SourcesScreen({
  onOpen,
  onImage,
  setError,
  busy,
}: {
  onOpen: (s: Source, label: string) => void;
  onImage: (drive: Drive, out: string) => void;
  setError: (e: string | null) => void;
  busy: boolean;
}) {
  const [drives, setDrives] = useState<DriveList | null>(null);
  const [picked, setPicked] = useState<Drive | null>(null);

  const refresh = useCallback(() => {
    listDrives().then(setDrives).catch((e) => setError(String(e)));
  }, [setError]);
  useEffect(refresh, [refresh]);

  const pickImage = async () => {
    const path = await open({
      title: "Open disk image",
      filters: [
        { name: "Disk images", extensions: ["img", "dd", "raw", "bin", "image"] },
        { name: "All files", extensions: ["*"] },
      ],
    });
    if (typeof path === "string") onOpen({ kind: "image", path }, imgName(path));
  };

  const startImaging = async (drive: Drive) => {
    const suggested = `${(drive.model ?? "drive").replace(/[^\w ,-]/g, "").trim() || "drive"}.img`;
    const out = await save({
      title: "Save the drive image as…",
      defaultPath: suggested,
      filters: [{ name: "Disk image", extensions: ["img"] }],
    });
    if (typeof out === "string") {
      setPicked(null);
      onImage(drive, out);
    }
  };

  const driveLabel = (d: Drive) =>
    `${[d.vendor, d.model].filter(Boolean).join(" ") || `Drive ${d.index}`}`;

  return (
    <main className="content">
      <section className="hero">
        <h1>Bring your files back.</h1>
        <p className="muted">
          Pick the drive your files disappeared from. Recover only ever{" "}
          <b>reads</b> it — nothing is written to a drive being rescued.
        </p>
      </section>

      {busy && (
        <div className="big-wait">
          <div className="spinner" />
          Reading the drive…
        </div>
      )}

      {!busy && drives !== null && !drives.elevated && (
        <div className="banner warn">
          <span className="grow">
            Windows only lets administrators read drives directly. One click
            and Recover restarts with permission.
          </span>
          <button className="primary" onClick={() => relaunchElevated()}>
            Restart as administrator
          </button>
        </div>
      )}

      {!busy && (
        <>
          <div className="section-head">
            Your drives
            <button className="ghost" onClick={refresh}>
              ↻ Refresh
            </button>
          </div>
          {drives === null ? (
            <div className="muted">Looking for drives…</div>
          ) : (
            <div className="drive-grid">
              {drives.disks.map((d) => (
                <div
                  key={d.index}
                  className="card drive-card"
                  role="button"
                  onClick={() => setPicked(d)}
                >
                  <div className="drive-icon">
                    {d.removable ? <UsbIcon /> : <DiskIcon />}
                  </div>
                  <div className="drive-body">
                    <div className="drive-head">
                      <span className="drive-model">{driveLabel(d)}</span>
                      {d.removable && (
                        <span className="chip chip-accent">USB</span>
                      )}
                    </div>
                    <div className="drive-sub">
                      {d.size_display ?? formatSize(d.size_bytes)} ·{" "}
                      {d.bus_name}
                      {d.volumes.length > 0 && <> · {d.volumes.join(" ")}</>}
                    </div>
                  </div>
                </div>
              ))}
            </div>
          )}

          <div className="advanced-row">
            <span>Already made an image?</span>
            <button className="linkish" onClick={pickImage}>
              Open a disk image file…
            </button>
          </div>
        </>
      )}

      {picked && drives && (
        <div className="overlay" onClick={() => setPicked(null)}>
          <div className="modal" onClick={(e) => e.stopPropagation()}>
            <h1>{driveLabel(picked)}</h1>
            <p className="muted" style={{ marginTop: 4 }}>
              {picked.size_display ?? formatSize(picked.size_bytes)} ·{" "}
              {picked.bus_name}
              {picked.volumes.length > 0 && <> · {picked.volumes.join(" ")}</>}
            </p>

            {!drives.elevated ? (
              <>
                <p>
                  Reading a drive directly needs administrator permission.
                  Recover will restart and come straight back here.
                </p>
                <div className="modal-actions">
                  <button className="ghost" onClick={() => setPicked(null)}>
                    Cancel
                  </button>
                  <button className="primary" onClick={() => relaunchElevated()}>
                    Restart as administrator
                  </button>
                </div>
              </>
            ) : (
              <div className="choice-list">
                <div
                  className="card choice"
                  role="button"
                  onClick={() => {
                    const d = picked;
                    setPicked(null);
                    onOpen(
                      { kind: "device", index: d.index },
                      driveLabel(d),
                    );
                  }}
                >
                  <div className="choice-title">
                    ⚡ Quick scan <span className="chip chip-accent">recommended</span>
                  </div>
                  <div className="muted">
                    Reads only the drive's file tables — takes seconds to a few
                    minutes, even on big drives. Finds deleted files with their
                    names and folders.
                  </div>
                </div>
                <div
                  className="card choice"
                  role="button"
                  onClick={() => startImaging(picked)}
                >
                  <div className="choice-title">🛟 Deep rescue (image first)</div>
                  <div className="muted">
                    Copies the whole drive into an image file, skipping bad
                    sectors, then recovers from the copy. The safest choice for
                    a failing or clicking drive — but it reads every byte, so
                    allow roughly a minute per GB.
                  </div>
                </div>
                <div className="modal-actions">
                  <button className="ghost" onClick={() => setPicked(null)}>
                    Cancel
                  </button>
                </div>
              </div>
            )}
          </div>
        </div>
      )}
    </main>
  );
}

const DiskIcon = () => (
  <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8">
    <rect x="3" y="5" width="18" height="14" rx="2.5" />
    <circle cx="12" cy="12" r="3.4" />
    <circle cx="12" cy="12" r="0.6" fill="currentColor" />
  </svg>
);

const UsbIcon = () => (
  <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8">
    <rect x="7" y="8" width="10" height="13" rx="2" />
    <rect x="9.5" y="3" width="5" height="5" rx="1" />
    <path d="M11 5.5h0.01M13 5.5h0.01" strokeLinecap="round" />
  </svg>
);

/* ───────────────────────── imaging ───────────────────────── */

function ImagingScreen({
  drive,
  out,
  onDone,
  onAbort,
}: {
  drive: Drive;
  out: string;
  onDone: (img: string) => void;
  onAbort: () => void;
}) {
  const [prog, setProg] = useState<ImageProgress | null>(null);
  const [logs, setLogs] = useState<string[]>([]);
  const [cancelling, setCancelling] = useState(false);
  const [failed, setFailed] = useState<string | null>(null);
  const speedRef = useRef<{ t: number; done: number } | null>(null);
  const [speed, setSpeed] = useState(0);
  const started = useRef(false);

  useEffect(() => {
    if (started.current) return;
    started.current = true;
    const unsubs: (() => void)[] = [];
    onImageProgress((p) => {
      setProg(p);
      const done = p.rescued + p.bad;
      const now = Date.now();
      const prev = speedRef.current;
      if (prev && now - prev.t > 900) {
        setSpeed(((done - prev.done) / (now - prev.t)) * 1000);
        speedRef.current = { t: now, done };
      } else if (!prev) {
        speedRef.current = { t: now, done };
      }
    }).then((u) => unsubs.push(u));
    onImageLog((l) => setLogs((ls) => [...ls, l])).then((u) => unsubs.push(u));

    imageDevice(drive.index, out)
      .then((s) => {
        if (s.interrupted) {
          setLogs((ls) => [
            ...ls,
            `stopped: ${formatSize(s.remaining)} not yet read — starting again resumes where it left off`,
          ]);
          setFailed("Imaging was stopped before finishing.");
        } else {
          setLogs((ls) => [
            ...ls,
            `image complete: ${formatSize(s.rescued)} rescued` +
              (s.bad > 0 ? `, ${formatSize(s.bad)} unreadable (zero-filled)` : ", no bad sectors"),
          ]);
          onDone(s.out);
        }
      })
      .catch((e) => setFailed(String(e)));
    return () => unsubs.forEach((u) => u());
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const done = prog ? prog.rescued + prog.bad : 0;
  const total = prog?.total ?? drive.size_bytes ?? 0;
  const pct = total > 0 ? (done / total) * 100 : 0;
  const eta = speed > 0 && total > done ? (total - done) / speed : null;

  return (
    <main className="content">
      <section className="hero">
        <h1>Creating a safety image…</h1>
        <p className="muted">
          Copying {[drive.vendor, drive.model].filter(Boolean).join(" ")} into{" "}
          <span className="mono">{out}</span>. You can stop at any time —
          imaging resumes where it left off.
        </p>
      </section>

      <div className="card">
        <div className="image-stats">
          <div className="stat">
            <div className="stat-big">{pct.toFixed(1)}%</div>
            <div className="muted">
              {formatSize(done)} of {formatSize(total)}
            </div>
          </div>
          <div className="stat">
            <div className="stat-big">{speed > 0 ? `${formatSize(speed)}/s` : "—"}</div>
            <div className="muted">
              {eta !== null ? `about ${formatEta(eta)} left` : "speed"}
            </div>
          </div>
          <div className="stat">
            <div className="stat-big" style={{ color: prog?.bad ? "var(--danger)" : undefined }}>
              {formatSize(prog?.bad ?? 0)}
            </div>
            <div className="muted">unreadable (skipped)</div>
          </div>
          <div className="stat">
            <div className="stat-big" style={{ textTransform: "capitalize" }}>
              {prog?.phase ?? "starting"}
            </div>
            <div className="muted">phase</div>
          </div>
        </div>
        <div className="progress-track">
          <div className="progress-fill" style={{ width: `${pct}%` }} />
        </div>
      </div>

      {logs.length > 0 && (
        <div className="card log-card">
          {logs.map((l, i) => (
            <div key={i} className="log-line mono">
              {l}
            </div>
          ))}
        </div>
      )}

      <div className="modal-actions" style={{ marginTop: 16 }}>
        {failed ? (
          <>
            <span className="muted grow">{failed}</span>
            <button onClick={onAbort}>Back</button>
          </>
        ) : (
          <button
            disabled={cancelling}
            onClick={() => {
              setCancelling(true);
              cancelImage();
            }}
          >
            {cancelling ? "Stopping…" : "Stop (resumable)"}
          </button>
        )}
      </div>
    </main>
  );
}

function formatEta(s: number): string {
  if (s < 90) return `${Math.ceil(s)} s`;
  if (s < 5400) return `${Math.ceil(s / 60)} min`;
  return `${(s / 3600).toFixed(1)} h`;
}

/* ───────────────────────── volumes ───────────────────────── */

function VolumesScreen({
  report,
  onPick,
}: {
  report: ScanReport;
  onPick: (v: number | null) => void;
}) {
  return (
    <main className="content">
      <section className="hero">
        <h1>Pick a volume</h1>
        <p className="muted">
          {formatSize(report.source_size)} source ·{" "}
          {String(report.table).toUpperCase()} partition table
        </p>
      </section>
      {report.warnings.map((w, i) => (
        <div key={i} className="banner warn">
          {w}
        </div>
      ))}
      <div className="drive-grid">
        {report.volumes.map((v) => {
          const ok = FS_SUPPORTED.includes(v.fs);
          return (
            <div
              key={v.index}
              className={"card drive-card" + (ok ? "" : " disabled")}
              onClick={ok ? () => onPick(v.index) : undefined}
              role="button"
            >
              <div className="drive-icon">
                <DiskIcon />
              </div>
              <div className="drive-body">
                <div className="drive-head">
                  <span className="drive-model">
                    {v.fs_name}
                    {v.label ? ` — ${v.label}` : ""}
                  </span>
                  {!ok && <span className="chip">not recoverable here</span>}
                </div>
                <div className="drive-sub">{formatSize(v.size_bytes)}</div>
              </div>
            </div>
          );
        })}
        {report.volumes.length === 0 && (
          <div className="muted">
            No recognizable filesystem on this source.
          </div>
        )}
      </div>
    </main>
  );
}

/* ───────────────────────── files ───────────────────────── */

function fileEmoji(name: string, isDir: boolean): string {
  if (isDir) return "📁";
  const ext = name.split(".").pop()?.toLowerCase() ?? "";
  if (["jpg", "jpeg", "png", "gif", "webp", "bmp", "heic", "tif", "tiff"].includes(ext)) return "🖼";
  if (["mp4", "mov", "avi", "mkv", "webm", "wmv"].includes(ext)) return "🎬";
  if (["mp3", "wav", "flac", "ogg", "m4a"].includes(ext)) return "🎵";
  if (["doc", "docx", "pdf", "txt", "rtf", "odt"].includes(ext)) return "📄";
  if (["xls", "xlsx", "csv"].includes(ext)) return "📊";
  if (["zip", "rar", "7z", "gz"].includes(ext)) return "🗜";
  return "📦";
}

function FilesScreen({
  source,
  volume,
  setError,
}: {
  source: Source;
  volume: number | null;
  setError: (e: string | null) => void;
}) {
  const [all, setAll] = useState<FileEntry[] | null>(null);
  const [fsName, setFsName] = useState("");
  const [progress, setProgress] = useState<[number, number] | null>(null);
  const [filter, setFilter] = useState("");
  const [deletedOnly, setDeletedOnly] = useState(true);
  const [selected, setSelected] = useState<Set<number>>(new Set());
  const [restoring, setRestoring] = useState(false);
  const [results, setResults] = useState<{ files: RestoredFile[]; dest: string } | null>(null);

  useEffect(() => {
    let un: (() => void) | undefined;
    onProgress("list-progress", setProgress).then((u) => (un = u));
    listFiles(source, volume)
      .then((r) => {
        setFsName(r.fs_name);
        setAll(r.files);
      })
      .catch((e) => setError(String(e)))
      .finally(() => setProgress(null));
    return () => un?.();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const shown = useMemo(() => {
    if (!all) return [];
    const q = filter.toLowerCase();
    return all
      .filter((f) => (deletedOnly ? f.deleted : true))
      .filter((f) => !q || f.path.toLowerCase().includes(q))
      .slice(0, 5000);
  }, [all, filter, deletedOnly]);

  const selectable = useMemo(() => shown.filter((f) => !f.is_dir), [shown]);
  const selectedSize = useMemo(
    () => selectable.filter((f) => selected.has(f.id)).reduce((a, f) => a + f.size, 0),
    [selectable, selected],
  );

  const toggle = (id: number) => {
    const next = new Set(selected);
    if (next.has(id)) next.delete(id);
    else next.add(id);
    setSelected(next);
  };

  const allSelected = selectable.length > 0 && selectable.every((f) => selected.has(f.id));

  const doRestore = async () => {
    const dest = await open({ title: "Restore into which folder?", directory: true });
    if (typeof dest !== "string") return;
    setRestoring(true);
    setError(null);
    try {
      const res = await restoreFiles(source, volume, [...selected], dest);
      setResults({ files: res, dest });
      setSelected(new Set());
    } catch (e) {
      setError(String(e));
    } finally {
      setRestoring(false);
    }
  };

  if (results) {
    return (
      <ResultsScreen
        results={results.files}
        dest={results.dest}
        onBack={() => setResults(null)}
      />
    );
  }

  return (
    <main className="content wide">
      <div className="toolbar">
        <h1>Recoverable files</h1>
        {fsName && <span className="chip">{fsName}</span>}
        {all && <span className="muted">{shown.length} shown</span>}
        <span className="grow" />
        <input
          className="search"
          placeholder="Search names and folders…"
          value={filter}
          onChange={(e) => setFilter(e.target.value)}
        />
        <label className="check">
          <input
            type="checkbox"
            checked={deletedOnly}
            onChange={(e) => setDeletedOnly(e.target.checked)}
          />
          deleted only
        </label>
      </div>

      {all === null ? (
        <div className="big-wait">
          <div className="spinner" />
          Scanning the file tables…
          {progress && progress[1] > 0 && (
            <progress value={progress[0]} max={progress[1]} />
          )}
        </div>
      ) : shown.length === 0 ? (
        <div className="big-wait">
          {deletedOnly ? (
            <>
              No deleted files remain on this volume.
              <br />
              <span className="muted" style={{ fontSize: "var(--fs-app)" }}>
                Every trace has been reused or wiped — untick “deleted only” to
                browse existing files instead.
              </span>
            </>
          ) : (
            "Nothing matches the search."
          )}
        </div>
      ) : (
        <table className="files">
          <thead>
            <tr>
              <th style={{ width: 30 }}>
                <input
                  type="checkbox"
                  checked={allSelected}
                  onChange={() =>
                    setSelected(
                      allSelected ? new Set() : new Set(selectable.map((f) => f.id)),
                    )
                  }
                />
              </th>
              <th>Name</th>
              <th style={{ textAlign: "right" }}>Size</th>
              <th style={{ textAlign: "right" }}>Modified</th>
              <th>Chances</th>
            </tr>
          </thead>
          <tbody>
            {shown.map((f) => (
              <tr
                key={f.id}
                className={selected.has(f.id) ? "sel" : ""}
                onClick={() => !f.is_dir && toggle(f.id)}
              >
                <td>
                  {!f.is_dir && (
                    <input type="checkbox" checked={selected.has(f.id)} readOnly />
                  )}
                </td>
                <td className="path">
                  {fileEmoji(f.name, f.is_dir)}{" "}
                  <span className="fname">{f.name}</span>
                  {f.path !== f.name && (
                    <span className="muted"> — {f.path}</span>
                  )}
                </td>
                <td className="num">{f.is_dir ? "—" : formatSize(f.size)}</td>
                <td className="num">{formatTime(f.modified)}</td>
                <td>
                  <ConfidenceBadge f={f} />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}

      {selected.size > 0 && (
        <div className="footer-bar">
          <span>
            <b>{selected.size}</b> file{selected.size === 1 ? "" : "s"} ·{" "}
            {formatSize(selectedSize)}
          </span>
          <button className="ghost" onClick={() => setSelected(new Set())}>
            Clear
          </button>
          <button className="primary" disabled={restoring} onClick={doRestore}>
            {restoring ? "Restoring…" : "Restore selected…"}
          </button>
        </div>
      )}
    </main>
  );
}

function ConfidenceBadge({ f }: { f: FileEntry }) {
  if (f.is_dir) return <span className="muted">—</span>;
  if (!f.deleted) return <span className="chip chip-good">intact</span>;
  switch (f.confidence) {
    case "resident":
    case "good":
      return <span className="chip chip-good">very good</span>;
    case "partly_overwritten":
      return <span className="chip chip-bad">{f.overwritten_pct}% overwritten</span>;
    default:
      return <span className="chip chip-warn">unknown</span>;
  }
}

/* ───────────────────────── results ───────────────────────── */

function ResultsScreen({
  results,
  dest,
  onBack,
}: {
  results: RestoredFile[];
  dest: string;
  onBack: () => void;
}) {
  const ok = results.filter((r) => r.ok && r.verdict === "valid").length;
  const warn = results.filter((r) => r.ok && r.verdict !== "valid").length;
  const failed = results.filter((r) => !r.ok).length;
  return (
    <main className="content wide">
      <div className="toolbar">
        <h1>Done — files restored</h1>
        <span className="grow" />
        <button className="ghost" onClick={onBack}>
          ← Back to files
        </button>
        <button className="primary" onClick={() => openFolder(dest)}>
          Open folder
        </button>
      </div>
      <p style={{ display: "flex", gap: 8 }}>
        <span className="chip chip-good">{ok} verified clean</span>
        {warn > 0 && <span className="chip chip-warn">{warn} with warnings</span>}
        {failed > 0 && <span className="chip chip-bad">{failed} failed</span>}
      </p>
      <table className="files">
        <thead>
          <tr>
            <th>File</th>
            <th style={{ textAlign: "right" }}>Size</th>
            <th>Health check</th>
            <th>Notes</th>
          </tr>
        </thead>
        <tbody>
          {results.map((r, i) => (
            <tr key={i}>
              <td className="path">
                {fileEmoji(r.file, false)}{" "}
                <span className="fname">{r.file || r.original_path}</span>
              </td>
              <td className="num">{formatSize(r.len)}</td>
              <td>
                {!r.ok ? (
                  <span className="chip chip-bad">failed</span>
                ) : r.verdict === "valid" ? (
                  <span className="chip chip-good">✓ opens fine</span>
                ) : r.verdict === "suspect" ? (
                  <span className="chip chip-warn">may be damaged</span>
                ) : (
                  <span className="chip chip-bad">damaged</span>
                )}
              </td>
              <td className="muted" style={{ whiteSpace: "normal" }}>
                {r.error ?? r.reasons.join("; ")}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </main>
  );
}

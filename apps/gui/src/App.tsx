import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { open, save } from "@tauri-apps/plugin-dialog";
import {
  CarveFound,
  CarveSummary,
  Drive,
  DriveList,
  FileEntry,
  ImageProgress,
  RestoredFile,
  ScanReport,
  Source,
  cancelCarve,
  cancelImage,
  carveSource,
  formatSize,
  formatTime,
  imageDevice,
  listDrives,
  listFiles,
  onCarveFound,
  onCarveProgress,
  onImageLog,
  onImageProgress,
  onProgress,
  openFolder,
  previewFile,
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

/** What to image/scan: a whole disk or a single partition letter. */
type Target = { index?: number; letter?: string; label: string; size: number | null };

type Screen =
  | { name: "sources" }
  | { name: "imaging"; target: Target; out: string }
  | { name: "carving"; source: Source; label: string; out: string }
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
          onImage={(target, out) => setScreen({ name: "imaging", target, out })}
          onCarve={(source, label, out) =>
            setScreen({ name: "carving", source, label, out })
          }
          setError={setError}
          busy={busy}
        />
      )}
      {screen.name === "imaging" && (
        <ImagingScreen
          target={screen.target}
          out={screen.out}
          onDone={(img) => openSource({ kind: "image", path: img }, imgName(img))}
          onAbort={() => setScreen({ name: "sources" })}
        />
      )}
      {screen.name === "carving" && (
        <CarvingScreen
          source={screen.source}
          label={screen.label}
          out={screen.out}
          onBack={() => setScreen({ name: "sources" })}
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
  onCarve,
  setError,
  busy,
}: {
  onOpen: (s: Source, label: string) => void;
  onImage: (target: Target, out: string) => void;
  onCarve: (source: Source, label: string, out: string) => void;
  setError: (e: string | null) => void;
  busy: boolean;
}) {
  const [drives, setDrives] = useState<DriveList | null>(null);
  const [picked, setPicked] = useState<Drive | null>(null);
  // Which part of the picked drive: a letter, or null for the whole drive.
  const [part, setPart] = useState<string | null | undefined>(undefined);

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

  const driveLabel = (d: Drive) =>
    `${[d.vendor, d.model].filter(Boolean).join(" ") || `Drive ${d.index}`}`;

  const close = () => {
    setPicked(null);
    setPart(undefined);
  };

  /** Target from the current drive + part selection. */
  const target = (d: Drive): Target =>
    part
      ? { letter: part, label: `${part}:`, size: null }
      : { index: d.index, label: driveLabel(d), size: d.size_bytes };

  const sourceOf = (d: Drive): Source =>
    part ? { kind: "volume", letter: part } : { kind: "device", index: d.index };

  const startQuick = (d: Drive) => {
    const t = target(d);
    const s = sourceOf(d);
    close();
    onOpen(s, t.label);
  };

  const startDeepScan = async (d: Drive) => {
    const t = target(d);
    const s = sourceOf(d);
    const out = await open({
      title: "Put recovered files into which folder? (must be a different drive)",
      directory: true,
    });
    if (typeof out === "string") {
      close();
      onCarve(s, t.label, out);
    }
  };

  const startImaging = async (d: Drive) => {
    const t = target(d);
    const base = part
      ? `drive-${part}`
      : (d.model ?? "drive").replace(/[^\w ,-]/g, "").trim() || "drive";
    const out = await save({
      title: "Save the safety image as… (must be a different drive)",
      defaultPath: `${base}.img`,
      filters: [{ name: "Disk image", extensions: ["img"] }],
    });
    if (typeof out === "string") {
      close();
      onImage(t, out);
    }
  };

  // Partition letters of the picked drive ("C:" -> "C").
  const parts = (d: Drive) => d.volumes.map((v) => v.replace(":", ""));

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
        <div className="overlay" onClick={close}>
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
                  <button className="ghost" onClick={close}>
                    Cancel
                  </button>
                  <button className="primary" onClick={() => relaunchElevated()}>
                    Restart as administrator
                  </button>
                </div>
              </>
            ) : part === undefined && parts(picked).length > 1 ? (
              <div className="choice-list">
                <p className="muted" style={{ marginTop: 10 }}>
                  This is one physical drive holding{" "}
                  {picked.volumes.join(" and ")} — Windows shows partitions as
                  separate drives. What should Recover look at?
                </p>
                {parts(picked).map((l) => (
                  <div
                    key={l}
                    className="card choice"
                    role="button"
                    onClick={() => setPart(l)}
                  >
                    <div className="choice-title">
                      💾 Only {l}:{" "}
                      {l.toUpperCase() === "C" && (
                        <span className="chip chip-warn">Windows drive</span>
                      )}
                    </div>
                    <div className="muted">
                      Just this partition — faster, and a smaller image if you
                      make one.
                    </div>
                  </div>
                ))}
                <div className="card choice" role="button" onClick={() => setPart(null)}>
                  <div className="choice-title">🗄 The whole drive</div>
                  <div className="muted">
                    All partitions plus the space between them — for wiped
                    partition tables or when unsure where the files were.
                  </div>
                </div>
                <div className="modal-actions">
                  <button className="ghost" onClick={close}>
                    Cancel
                  </button>
                </div>
              </div>
            ) : (
              <div className="choice-list">
                {part !== undefined && parts(picked).length > 1 && (
                  <p className="muted" style={{ marginTop: 10 }}>
                    Scanning <b>{part ? `${part}: only` : "the whole drive"}</b>{" "}
                    <button className="linkish" onClick={() => setPart(undefined)}>
                      change
                    </button>
                  </p>
                )}
                <div className="card choice" role="button" onClick={() => startQuick(picked)}>
                  <div className="choice-title">
                    ⚡ Quick scan{" "}
                    <span className="chip chip-accent">recommended</span>
                  </div>
                  <div className="muted">
                    Reads only the file tables — seconds to a few minutes, even
                    on big drives. Finds deleted files with names and folders.
                    Needs no extra disk space.
                  </div>
                </div>
                <div className="card choice" role="button" onClick={() => startDeepScan(picked)}>
                  <div className="choice-title">🔍 Deep scan</div>
                  <div className="muted">
                    Reads every byte hunting for lost photos, videos and
                    documents by their signatures — works even after a format.
                    No image file: only the recovered files take space. Slow
                    (roughly a minute per GB), stoppable anytime.
                  </div>
                </div>
                <div className="card choice" role="button" onClick={() => startImaging(picked)}>
                  <div className="choice-title">🛟 Deep rescue (image first)</div>
                  <div className="muted">
                    For failing or clicking drives: safety-copies everything
                    into an image file first, then recovers from the copy.
                    Needs free space equal to{" "}
                    {part
                      ? `the size of ${part}:`
                      : `the whole drive (${
                          picked.size_display ?? formatSize(picked.size_bytes)
                        })`}{" "}
                    on another drive.
                  </div>
                </div>
                <div className="modal-actions">
                  <button className="ghost" onClick={close}>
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
  target,
  out,
  onDone,
  onAbort,
}: {
  target: Target;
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

    imageDevice({ index: target.index, letter: target.letter }, out)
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
              (s.bad > 0
                ? `, ${formatSize(s.bad)} unreadable (zero-filled)`
                : ", no bad sectors"),
          ]);
          onDone(s.out);
        }
      })
      .catch((e) => setFailed(String(e)));
    return () => unsubs.forEach((u) => u());
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const done = prog ? prog.rescued + prog.bad : 0;
  const total = prog?.total ?? target.size ?? 0;
  const pct = total > 0 ? (done / total) * 100 : 0;
  const eta = speed > 0 && total > done ? (total - done) / speed : null;

  return (
    <main className="content">
      <section className="hero">
        <h1>Creating a safety image…</h1>
        <p className="muted">
          Copying {target.label} into <span className="mono">{out}</span>. You
          can stop at any time — imaging resumes where it left off.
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
            <div
              className="stat-big"
              style={{ color: prog?.bad ? "var(--danger)" : undefined }}
            >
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

/* ───────────────────────── deep scan (carve) ───────────────────────── */

function CarvingScreen({
  source,
  label,
  out,
  onBack,
}: {
  source: Source;
  label: string;
  out: string;
  onBack: () => void;
}) {
  const [prog, setProg] = useState<{ pos: number; total: number } | null>(null);
  const [found, setFound] = useState<CarveFound | null>(null);
  const [summary, setSummary] = useState<CarveSummary | null>(null);
  const [failed, setFailed] = useState<string | null>(null);
  const [cancelling, setCancelling] = useState(false);
  const speedRef = useRef<{ t: number; pos: number } | null>(null);
  const [speed, setSpeed] = useState(0);
  const started = useRef(false);

  useEffect(() => {
    if (started.current) return;
    started.current = true;
    const unsubs: (() => void)[] = [];
    onCarveProgress((p) => {
      setProg(p);
      const now = Date.now();
      const prev = speedRef.current;
      if (prev && now - prev.t > 900) {
        setSpeed(((p.pos - prev.pos) / (now - prev.t)) * 1000);
        speedRef.current = { t: now, pos: p.pos };
      } else if (!prev) {
        speedRef.current = { t: now, pos: p.pos };
      }
    }).then((u) => unsubs.push(u));
    onCarveFound(setFound).then((u) => unsubs.push(u));

    carveSource(source, out)
      .then(setSummary)
      .catch((e) => setFailed(String(e)));
    return () => unsubs.forEach((u) => u());
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  if (summary) {
    return (
      <main className="content">
        <section className="hero">
          <h1>
            {summary.interrupted ? "Deep scan stopped" : "Deep scan finished"} —{" "}
            {summary.files} file{summary.files === 1 ? "" : "s"} recovered
          </h1>
          <p className="muted">
            {formatSize(summary.bytes)} saved into{" "}
            <span className="mono">{summary.out}</span>
            {summary.interrupted &&
              " — stopped early, so this is what was found up to that point."}
          </p>
        </section>
        <p style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
          <span className="chip chip-good">{summary.valid} look healthy</span>
          {summary.suspect > 0 && (
            <span className="chip chip-warn">{summary.suspect} may be damaged</span>
          )}
          {summary.corrupt > 0 && (
            <span className="chip chip-bad">{summary.corrupt} damaged</span>
          )}
        </p>
        {summary.by_format.length > 0 && (
          <table className="files" style={{ maxWidth: 480 }}>
            <thead>
              <tr>
                <th>Type</th>
                <th style={{ textAlign: "right" }}>Files</th>
                <th style={{ textAlign: "right" }}>Size</th>
              </tr>
            </thead>
            <tbody>
              {summary.by_format.map((f) => (
                <tr key={f.format}>
                  <td className="path">
                    {fileEmoji(`x.${f.format}`, false)}{" "}
                    <span className="fname">{f.format}</span>
                  </td>
                  <td className="num">{f.count}</td>
                  <td className="num">{formatSize(f.bytes)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        <div className="modal-actions" style={{ marginTop: 16, justifyContent: "flex-start" }}>
          <button className="ghost" onClick={onBack}>
            ← Back to drives
          </button>
          <button className="primary" onClick={() => openFolder(summary.out)}>
            Open folder
          </button>
        </div>
        <p className="muted" style={{ marginTop: 14 }}>
          Deep scan finds files by content, so original names and folders
          can't be known — files are named by where they were found. Open the
          folder and sort by type.
        </p>
      </main>
    );
  }

  const pct = prog && prog.total > 0 ? (prog.pos / prog.total) * 100 : 0;
  const eta =
    prog && speed > 0 && prog.total > prog.pos
      ? (prog.total - prog.pos) / speed
      : null;

  return (
    <main className="content">
      <section className="hero">
        <h1>Deep scanning {label}…</h1>
        <p className="muted">
          Reading every byte and rescuing files the moment they're found —
          already-found files are safe in <span className="mono">{out}</span>{" "}
          even if you stop.
        </p>
      </section>

      <div className="card">
        <div className="image-stats">
          <div className="stat">
            <div className="stat-big">{pct.toFixed(1)}%</div>
            <div className="muted">
              {formatSize(prog?.pos ?? 0)} of {formatSize(prog?.total ?? 0)}
            </div>
          </div>
          <div className="stat">
            <div className="stat-big">{found?.count ?? 0}</div>
            <div className="muted">files found</div>
          </div>
          <div className="stat">
            <div className="stat-big">{formatSize(found?.bytes ?? 0)}</div>
            <div className="muted">recovered so far</div>
          </div>
          <div className="stat">
            <div className="stat-big">
              {speed > 0 ? `${formatSize(speed)}/s` : "—"}
            </div>
            <div className="muted">
              {eta !== null ? `about ${formatEta(eta)} left` : "speed"}
            </div>
          </div>
        </div>
        <div className="progress-track">
          <div className="progress-fill" style={{ width: `${pct}%` }} />
        </div>
        {found && (
          <p className="muted" style={{ marginTop: 10, marginBottom: 0 }}>
            latest: {fileEmoji(found.file, false)}{" "}
            <span className="mono">{found.file}</span> (
            {formatSize(found.len)})
          </p>
        )}
      </div>

      <div className="modal-actions" style={{ marginTop: 16 }}>
        {failed ? (
          <>
            <span className="muted grow">{failed}</span>
            <button onClick={onBack}>Back</button>
          </>
        ) : (
          <button
            disabled={cancelling}
            onClick={() => {
              setCancelling(true);
              cancelCarve();
            }}
          >
            {cancelling ? "Stopping…" : "Stop and keep what's found"}
          </button>
        )}
      </div>
    </main>
  );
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
          <div className="muted">No recognizable filesystem on this source.</div>
        )}
      </div>
    </main>
  );
}

/* ───────────────────────── files ───────────────────────── */

const CATEGORIES: Record<string, { label: string; icon: string; exts: string[] }> = {
  images: {
    label: "Photos",
    icon: "🖼",
    exts: "jpg jpeg png gif webp bmp heic heif tif tiff avif raw cr2 nef arw dng psd svg ico".split(" "),
  },
  videos: {
    label: "Videos",
    icon: "🎬",
    exts: "mp4 mov avi mkv webm wmv flv m4v mpg mpeg 3gp mts".split(" "),
  },
  audio: {
    label: "Audio",
    icon: "🎵",
    exts: "mp3 wav flac ogg m4a aac wma opus mid".split(" "),
  },
  docs: {
    label: "Documents",
    icon: "📄",
    exts: "doc docx pdf txt rtf odt xls xlsx csv ppt pptx md eml msg html htm".split(" "),
  },
  archives: {
    label: "Archives",
    icon: "🗜",
    exts: "zip rar 7z gz tar bz2 xz iso cab".split(" "),
  },
};

function extOf(name: string): string {
  const i = name.lastIndexOf(".");
  return i > 0 ? name.slice(i + 1).toLowerCase() : "";
}

function categoryOf(name: string): string {
  const e = extOf(name);
  for (const [key, c] of Object.entries(CATEGORIES)) {
    if (c.exts.includes(e)) return key;
  }
  return "other";
}

function fileEmoji(name: string, isDir: boolean): string {
  if (isDir) return "📁";
  const cat = categoryOf(name);
  return cat === "other" ? "📦" : CATEGORIES[cat].icon;
}

const PREVIEWABLE = new Set(["jpg", "jpeg", "png", "gif", "webp", "bmp", "svg", "avif"]);
const MIME: Record<string, string> = {
  jpg: "image/jpeg",
  jpeg: "image/jpeg",
  png: "image/png",
  gif: "image/gif",
  webp: "image/webp",
  bmp: "image/bmp",
  svg: "image/svg+xml",
  avif: "image/avif",
};

type SortKey = "name" | "size" | "modified";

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
  const [category, setCategory] = useState<string>("all");
  const [mode, setMode] = useState<"folders" | "flat">("folders");
  const [cwd, setCwd] = useState<string[]>([]);
  const [sort, setSort] = useState<{ key: SortKey; dir: 1 | -1 }>({ key: "name", dir: 1 });
  const [selected, setSelected] = useState<Set<number>>(new Set());
  const [restoring, setRestoring] = useState(false);
  const [results, setResults] = useState<{ files: RestoredFile[]; dest: string } | null>(null);
  const [preview, setPreview] = useState<FileEntry | null>(null);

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

  // search or category active -> flat results regardless of mode
  const searching = filter.trim() !== "" || category !== "all";

  const matchesFilters = useCallback(
    (f: FileEntry) => {
      if (deletedOnly && !f.deleted) return false;
      if (category !== "all" && categoryOf(f.name) !== category) return false;
      const q = filter.trim().toLowerCase();
      if (q && !f.path.toLowerCase().includes(q)) return false;
      return true;
    },
    [deletedOnly, category, filter],
  );

  const prefix = cwd.length ? cwd.join("/") + "/" : "";

  const { dirs, files, capped } = useMemo(() => {
    if (!all) return { dirs: [] as FileEntry[], files: [] as FileEntry[], capped: false };
    let files: FileEntry[];
    let dirs: FileEntry[] = [];
    if (searching || mode === "flat") {
      files = all.filter((f) => !f.is_dir && matchesFilters(f));
    } else {
      // folder mode: entries directly inside cwd
      files = all.filter(
        (f) =>
          !f.is_dir &&
          f.path.startsWith(prefix) &&
          !f.path.slice(prefix.length).includes("/") &&
          matchesFilters(f),
      );
      dirs = all.filter(
        (f) =>
          f.is_dir &&
          f.path.startsWith(prefix) &&
          f.path.length > prefix.length &&
          !f.path.slice(prefix.length).includes("/"),
      );
      dirs.sort((a, b) => a.name.localeCompare(b.name));
    }
    const cmp = (a: FileEntry, b: FileEntry) => {
      const d =
        sort.key === "name"
          ? a.name.localeCompare(b.name)
          : sort.key === "size"
            ? a.size - b.size
            : a.modified - b.modified;
      return d * sort.dir;
    };
    files.sort(cmp);
    const capped = files.length > 5000;
    return { dirs, files: capped ? files.slice(0, 5000) : files, capped };
  }, [all, searching, mode, prefix, matchesFilters, sort]);

  const selectable = files;
  const selectedSize = useMemo(
    () => (all ? all.filter((f) => selected.has(f.id)).reduce((a, f) => a + f.size, 0) : 0),
    [all, selected],
  );

  const toggle = (id: number) => {
    const next = new Set(selected);
    if (next.has(id)) next.delete(id);
    else next.add(id);
    setSelected(next);
  };

  const allSelected = selectable.length > 0 && selectable.every((f) => selected.has(f.id));

  const header = (key: SortKey, label: string, right = false) => (
    <th
      className="sortable"
      style={right ? { textAlign: "right" } : undefined}
      onClick={() =>
        setSort((s) => ({ key, dir: s.key === key ? ((-s.dir) as 1 | -1) : key === "name" ? 1 : -1 }))
      }
    >
      {label}
      {sort.key === key && <span className="sort-arrow">{sort.dir === 1 ? "▲" : "▼"}</span>}
    </th>
  );

  const doRestore = async (ids: number[]) => {
    const dest = await open({ title: "Restore into which folder?", directory: true });
    if (typeof dest !== "string") return;
    setRestoring(true);
    setError(null);
    try {
      const res = await restoreFiles(source, volume, ids, dest);
      setResults({ files: res, dest });
      setSelected(new Set());
      setPreview(null);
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
        <span className="grow" />
        <div className="segmented">
          <button
            className={mode === "folders" && !searching ? "seg on" : "seg"}
            onClick={() => {
              setMode("folders");
              setCategory("all");
              setFilter("");
            }}
          >
            Folders
          </button>
          <button
            className={mode === "flat" || searching ? "seg on" : "seg"}
            onClick={() => setMode("flat")}
          >
            All files
          </button>
        </div>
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

      <div className="cat-row">
        <button
          className={"chip cat" + (category === "all" ? " chip-accent" : "")}
          onClick={() => setCategory("all")}
        >
          Everything
        </button>
        {Object.entries(CATEGORIES).map(([key, c]) => (
          <button
            key={key}
            className={"chip cat" + (category === key ? " chip-accent" : "")}
            onClick={() => setCategory(category === key ? "all" : key)}
          >
            {c.icon} {c.label}
          </button>
        ))}
        <span className="grow" />
        {all && (
          <span className="muted">
            {files.length}
            {capped ? "+" : ""} file{files.length === 1 ? "" : "s"}
            {capped ? " (showing the first 5000 — narrow it down)" : ""}
          </span>
        )}
      </div>

      {!searching && mode === "folders" && (
        <div className="breadcrumb">
          <button className="crumb" onClick={() => setCwd([])}>
            🏠 Home
          </button>
          {cwd.map((seg, i) => (
            <span key={i} style={{ display: "contents" }}>
              <span className="crumb-sep">›</span>
              <button className="crumb" onClick={() => setCwd(cwd.slice(0, i + 1))}>
                {seg === "?" ? "lost folders" : seg}
              </button>
            </span>
          ))}
        </div>
      )}

      {all === null ? (
        <div className="big-wait">
          <div className="spinner" />
          Scanning the file tables…
          {progress && progress[1] > 0 && (
            <progress value={progress[0]} max={progress[1]} />
          )}
        </div>
      ) : dirs.length === 0 && files.length === 0 ? (
        <div className="big-wait">
          {deletedOnly ? (
            <>
              Nothing deleted here.
              <br />
              <span className="muted" style={{ fontSize: "var(--fs-app)" }}>
                Try another folder, a different category, or untick “deleted
                only” to browse existing files.
              </span>
            </>
          ) : (
            "Nothing matches."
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
                  onChange={() => {
                    const next = new Set(selected);
                    if (allSelected) selectable.forEach((f) => next.delete(f.id));
                    else selectable.forEach((f) => next.add(f.id));
                    setSelected(next);
                  }}
                />
              </th>
              {header("name", "Name")}
              {header("size", "Size", true)}
              {header("modified", "Modified", true)}
              <th>Chances</th>
            </tr>
          </thead>
          <tbody>
            {dirs.map((d) => (
              <tr key={`d${d.id}`} className="dir-row" onClick={() => setCwd([...cwd, d.name])}>
                <td></td>
                <td className="path">
                  📁 <span className="fname">{d.name === "?" ? "lost folders" : d.name}</span>
                  {d.deleted && <span className="chip chip-bad" style={{ marginLeft: 8 }}>deleted</span>}
                </td>
                <td className="num">—</td>
                <td className="num">{formatTime(d.modified)}</td>
                <td className="muted">open ›</td>
              </tr>
            ))}
            {files.map((f) => (
              <tr
                key={f.id}
                className={selected.has(f.id) ? "sel" : ""}
                onClick={() => setPreview(f)}
              >
                <td onClick={(e) => e.stopPropagation()}>
                  <input
                    type="checkbox"
                    checked={selected.has(f.id)}
                    onChange={() => toggle(f.id)}
                  />
                </td>
                <td className="path">
                  {fileEmoji(f.name, false)} <span className="fname">{f.name}</span>
                  {(searching || mode === "flat") && f.path !== f.name && (
                    <span className="muted"> — {f.path.slice(0, f.path.length - f.name.length - 1)}</span>
                  )}
                </td>
                <td className="num">{formatSize(f.size)}</td>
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
          <button
            className="primary"
            disabled={restoring}
            onClick={() => doRestore([...selected])}
          >
            {restoring ? "Restoring…" : "Restore selected…"}
          </button>
        </div>
      )}

      {preview && (
        <PreviewPanel
          entry={preview}
          source={source}
          volume={volume}
          selected={selected.has(preview.id)}
          onToggle={() => toggle(preview.id)}
          onRestore={() => doRestore([preview.id])}
          onClose={() => setPreview(null)}
          restoring={restoring}
        />
      )}
    </main>
  );
}

function PreviewPanel({
  entry,
  source,
  volume,
  selected,
  onToggle,
  onRestore,
  onClose,
  restoring,
}: {
  entry: FileEntry;
  source: Source;
  volume: number | null;
  selected: boolean;
  onToggle: () => void;
  onRestore: () => void;
  onClose: () => void;
  restoring: boolean;
}) {
  const ext = extOf(entry.name);
  const canShow = PREVIEWABLE.has(ext);
  const [dataUrl, setDataUrl] = useState<string | null>(null);
  const [state, setState] = useState<"loading" | "ok" | "none" | "error">(
    canShow ? "loading" : "none",
  );

  useEffect(() => {
    let dead = false;
    setDataUrl(null);
    if (!canShow) {
      setState("none");
      return;
    }
    setState("loading");
    previewFile(source, volume, entry.id)
      .then((p) => {
        if (dead) return;
        setDataUrl(`data:${MIME[ext] ?? "application/octet-stream"};base64,${p.base64}`);
        setState("ok");
      })
      .catch(() => !dead && setState("error"));
    return () => {
      dead = true;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [entry.id]);

  return (
    <div className="overlay" onClick={onClose}>
      <div className="modal preview-modal" onClick={(e) => e.stopPropagation()}>
        <div className="preview-head">
          <span style={{ fontSize: 20 }}>{fileEmoji(entry.name, false)}</span>
          <div className="grow" style={{ minWidth: 0 }}>
            <div className="fname" style={{ fontSize: "var(--fs-lg)", fontWeight: 650 }}>
              {entry.name}
            </div>
            <div className="muted" style={{ fontSize: "var(--fs-sm)" }}>
              {entry.path}
            </div>
          </div>
          <button className="ghost" onClick={onClose}>
            ✕
          </button>
        </div>

        <div className="preview-body">
          {state === "loading" && (
            <div className="preview-wait">
              <div className="spinner" />
              Reading from the drive…
            </div>
          )}
          {state === "ok" && dataUrl && (
            <img
              src={dataUrl}
              alt={entry.name}
              onError={() => setState("error")}
            />
          )}
          {state === "error" && (
            <div className="preview-wait muted">
              This picture is too damaged to display — it may still partially
              recover.
            </div>
          )}
          {state === "none" && (
            <div className="preview-wait muted">
              No preview for this file type — recover it to open it.
            </div>
          )}
        </div>

        <div className="preview-meta">
          <span className="chip">{formatSize(entry.size)}</span>
          <span className="chip">{formatTime(entry.modified)}</span>
          <ConfidenceBadge f={entry} />
          {entry.notes.map((n, i) => (
            <span key={i} className="chip chip-warn">
              {n}
            </span>
          ))}
        </div>

        <div className="modal-actions">
          <button onClick={onToggle}>{selected ? "✓ Selected" : "Add to selection"}</button>
          <button className="primary" disabled={restoring} onClick={onRestore}>
            {restoring ? "Restoring…" : "Recover this file…"}
          </button>
        </div>
      </div>
    </div>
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

import { useEffect, useMemo, useRef, useState } from "react";
import { api } from "./api";
import { Guide } from "./Guide";
import { Scope } from "./Scope";
import type { Activity, Arrival } from "./Scope";
import { Stage } from "./Stage";
import type { Shot } from "./Stage";
import type { Verdict } from "./Transaction";
import { Chip, HttpStatus, labelled } from "./ui";
import { kindOf, shortLabels } from "./verdict";

interface Run { id: string; state: "SEALED" | "INCOMPLETE"; created_at: string }
interface Recorded {
  seq: number; observed_at: string; source: string; kind: string; evidence: string;
  request_id: string | null;
  data: { method?: string; route?: string; status?: number; place?: string; agent?: string };
  verdict?: Verdict | null;
}
interface Page {
  events: Recorded[]; next_offset: number | null; started_at: string | null; ended_at: string | null;
}
interface SessionReplay { id: string; records: Recorded[]; start: number | null }
const noArrivals: { current: Arrival[] } = { current: [] };
const bins = 120;
interface Item { record: Recorded; lane: "A" | "B"; session: string; ms: number }

function time(value: number) {
  return `${(value / 1000).toFixed(3)} 秒`;
}

async function loadReplay(id: string, signal: AbortSignal): Promise<SessionReplay> {
  const records: Recorded[] = [];
  let cursor: number | null = 0;
  let startedAt: string | null = null;
  while (cursor !== null) {
    const page: Page = await api<Page>(`/sessions/${id}/replay?offset=${cursor}`, { signal });
    records.push(...page.events);
    startedAt = page.started_at;
    cursor = page.next_offset;
  }
  return { id, records, start: startedAt ? new Date(startedAt).getTime() : null };
}

function relative(session: SessionReplay | undefined, lane: "A" | "B", anchor: string): Item[] {
  if (!session?.records.length) return [];
  const selected = session.records.find((event) => event.seq === Number(anchor));
  const origin = selected ? new Date(selected.observed_at).getTime() :
    session.start ?? new Date(session.records[0].observed_at).getTime();
  return session.records.map((record) => ({
    record, lane, session: session.id, ms: new Date(record.observed_at).getTime() - origin,
  }));
}

function upperBound(events: Item[], position: number) {
  let low = 0, high = events.length;
  while (low < high) {
    const next = Math.floor((low + high) / 2);
    if (events[next].ms <= position) low = next + 1;
    else high = next;
  }
  return low;
}

function shotsOf(events: Item[], lane: "A" | "B"): Shot[] {
  return events.filter((event) => event.lane === lane && event.record.kind === "http.completed").map(({ record, ms }) => ({
    ms, at: record.observed_at, method: record.data.method ?? "", uri: record.data.route ?? "/",
    agent: record.data.agent, place: record.data.place, verdict: record.verdict,
  }));
}

/** The whole range of the slider, so that a rush can be found before it is played. */
function activityOf(events: Item[], start: number, end: number): Activity | null {
  const leading = events.find((event) => event.lane === "A") ?? events[0];
  if (!leading || end <= start) return null;
  const origin = Date.parse(leading.record.observed_at) - leading.ms, width = (end - start) / bins;
  const lanes: Record<string, number[]> = {};
  for (const { record, ms } of events) {
    if (record.kind !== "http.completed" || ms < start || ms > end) continue;
    const lane = lanes[kindOf(record.verdict)] ??= Array<number>(bins).fill(0);
    lane[Math.min(bins - 1, Math.floor((ms - start) / width))]++;
  }
  const at = (ms: number) => new Date(origin + ms).toISOString();
  return { start: at(start), end: at(end), bin_seconds: width / 1000, lanes,
    starts: Array.from({ length: bins }, (_, index) => at(start + index * width)) };
}

function Source({ runId, runs, onChange, anchor, onAnchor, saved, lane }: {
  runId: string; runs: Run[]; onChange: (value: string) => void;
  anchor: string; onAnchor: (value: string) => void; saved?: SessionReplay; lane: "A" | "B";
}) {
  const changes = saved?.records.filter((event) => event.source === "configuration" || event.kind.startsWith("config."));
  return <div className="replay-source">
    <label>{lane} 実験<select value={runId} onChange={(event) => onChange(event.target.value)}>
      <option value="">選択なし</option>{runs.map((run) =>
        <option key={run.id} value={run.id}>{run.id.slice(0, 8)} · {new Date(run.created_at).toLocaleString("ja-JP")}</option>)}
    </select></label>
    {saved && <label>{lane} 同期点<select value={anchor} onChange={(event) => onAnchor(event.target.value)}>
      <option value="">開始時刻</option>
      {(changes?.length ? changes : (saved.records ?? []).slice(0, 200)).map((record) =>
        <option key={record.seq} value={record.seq}>#{record.seq} {record.data.route ?? record.kind}</option>)}
    </select></label>}
  </div>;
}

export function Replay() {
  const [runs, setRuns] = useState<Run[]>([]);
  const [a, setA] = useState(new URLSearchParams(location.search).get("session") || "");
  const [b, setB] = useState("");
  const [aData, setAData] = useState<SessionReplay>();
  const [bData, setBData] = useState<SessionReplay>();
  const [aAnchor, setAAnchor] = useState("");
  const [bAnchor, setBAnchor] = useState("");
  const [speed, setSpeed] = useState(1);
  const [playing, setPlaying] = useState(false);
  const [skipIdle, setSkipIdle] = useState(true);
  const [position, setPosition] = useState(0);
  const [cursor, setCursor] = useState(-1);
  const [range, setRange] = useState({ start: "", end: "" });
  const [error, setError] = useState("");
  const positionRef = useRef(position);
  const cursorRef = useRef(cursor);

  useEffect(() => {
    api<Run[]>("/sessions").then((rows) => {
      const saved = rows.filter((run) => run.state === "SEALED" || run.state === "INCOMPLETE");
      setRuns(saved);
      setA((selected) => selected || saved[0]?.id || "");
    }).catch(() => setError("保存済み実験を取得できませんでした。"));
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    setPlaying(false);
    setAData(undefined);
    if (a) loadReplay(a, controller.signal).then(setAData).catch(() => {
      if (!controller.signal.aborted) setError("実験 A の記録を取得できませんでした。");
    });
    return () => controller.abort();
  }, [a]);

  useEffect(() => {
    const controller = new AbortController();
    setPlaying(false);
    setBData(undefined);
    if (b) loadReplay(b, controller.signal).then(setBData).catch(() => {
      if (!controller.signal.aborted) setError("実験 B の記録を取得できませんでした。");
    });
    return () => controller.abort();
  }, [b]);

  const events = useMemo(() => [
    ...relative(aData, "A", aAnchor), ...relative(bData, "B", bAnchor),
  ].sort((left, right) => left.ms - right.ms || left.lane.localeCompare(right.lane) || left.record.seq - right.record.seq),
  [aData, bData, aAnchor, bAnchor]);

  const minimum = Math.min(0, events[0]?.ms ?? 0);
  const maximum = Math.max(0, events[events.length - 1]?.ms ?? 0);
  const start = range.start && Number.isFinite(Number(range.start)) ? Math.max(minimum, Math.min(maximum, Number(range.start) * 1000)) : minimum;
  const end = range.end && Number.isFinite(Number(range.end)) ? Math.max(start, Math.min(maximum, Number(range.end) * 1000)) : maximum;
  const first = upperBound(events, start - 0.001);
  const last = upperBound(events, end) - 1;
  const impact = events.findIndex((event, index) => index > cursor && index <= last &&
    event.record.evidence === "confirmed" && /impact|effect/.test(event.record.kind));

  const shotsA = useMemo(() => shotsOf(events, "A"), [events]);
  const shotsB = useMemo(() => shotsOf(events, "B"), [events]);
  const activity = useMemo(() => activityOf(events, start, end), [events, start, end]);
  const walls = useMemo(() => new Set(events.filter((event) => event.record.source === "waf").map((event) => event.lane)), [events]);
  const loading = Boolean(a && !aData || b && !bData) && !error;

  function seek(nextPosition: number, nextCursor: number) {
    positionRef.current = nextPosition;
    cursorRef.current = nextCursor;
    setPosition(nextPosition);
    setCursor(nextCursor);
  }

  useEffect(() => {
    setPlaying(false);
    seek(start, first - 1);
  }, [start, first, events]);

  useEffect(() => {
    if (!playing || first > last) return;
    let frame: number;
    let previous = 0;
    function tick(now: number) {
      const advance = previous ? (now - previous) * speed : 0;
      previous = now;
      const nextEvent = events[cursorRef.current + 1];
      let next = Math.min(end, positionRef.current + advance);
      if (skipIdle && nextEvent && nextEvent.ms - next > 2500) next = Math.min(end, nextEvent.ms);
      seek(next, Math.min(last, upperBound(events, next) - 1));
      if (next < end) frame = requestAnimationFrame(tick);
      else setPlaying(false);
    }
    frame = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(frame);
  }, [playing, speed, skipIdle, events, end, first, last]);

  const display = events.slice(Math.max(first, cursor - 39), cursor + 1).reverse();
  return <main className="workspace">
    <div className="page-heading"><h1>記録の再生</h1><Chip tone="info">再生データ</Chip></div>
    <Guide />
    {error && <p role="alert" className="error">{error}</p>}
    <section className="monitor" aria-label="攻撃の再生">
      <header><span className={`beacon${playing ? " on" : ""}`}><i aria-hidden="true" />{loading ? "読み込み中" : playing ? "再生中" : "停止中"}</span>
        <span className="replay-clock">{time(position)}</span></header>
      <div className="actions">
        <button className="primary" disabled={first > last} onClick={() => {
          if (!playing && cursor >= last) seek(start, first - 1);
          setPlaying(!playing);
        }}>{playing ? "一時停止" : "再生"}</button>
        <button disabled={cursor >= last || first > last} onClick={() => {
          setPlaying(false); const next = Math.max(first, cursor + 1); seek(events[next].ms, next);
        }}>1 件進める</button>
        <button disabled={impact < 0} onClick={() => {
          setPlaying(false); seek(events[impact].ms, impact);
        }}>影響確認へ移動</button>
        <label>再生速度<select value={speed} onChange={(event) => setSpeed(Number(event.target.value))}>
          {[0.25, 0.5, 1, 2, 4, 6, 10].map((value) => <option key={value} value={value}>{value} 倍</option>)}
        </select></label>
        <label className="check-label"><input type="checkbox" checked={skipIdle} onChange={(event) => setSkipIdle(event.target.checked)} />無通信をスキップ</label>
      </div>
      {shotsA.length > 0 && <Stage shots={shotsA} position={position} playing={playing} wall={walls.has("A")} lane={b ? "A" : undefined} />}
      {shotsB.length > 0 && <Stage shots={shotsB} position={position} playing={playing} wall={walls.has("B")} lane="B" />}
      <div className="replay-track">
        {activity && <Scope arrivals={noArrivals} live={false} activity={activity} playhead={(Math.max(start, Math.min(end, position)) - start) / (end - start)} />}
        <input type="range" aria-label="再生位置" min={start} max={end === start ? start + 1 : end}
          value={Math.max(start, Math.min(end, position))} disabled={!events.length || end === start}
          onChange={(event) => {
            setPlaying(false); const selected = Number(event.target.value); seek(selected, upperBound(events, selected) - 1);
          }} />
      </div>
    </section>
    <section className="panel">
      <div className="split">
        <Source runId={a} runs={runs} saved={aData} lane="A" anchor={aAnchor}
          onChange={(value) => { setA(value); setAAnchor(""); setError(""); }} onAnchor={setAAnchor} />
        <Source runId={b} runs={runs} saved={bData} lane="B" anchor={bAnchor}
          onChange={(value) => { setB(value); setBAnchor(""); setError(""); }} onAnchor={setBAnchor} />
      </div>
      <div className="actions">
        <label>開始（相対秒）<input type="number" step=".001" value={range.start} placeholder={String(minimum / 1000)}
          onChange={(event) => setRange({ ...range, start: event.target.value })} /></label>
        <label>終了（相対秒）<input type="number" step=".001" value={range.end} placeholder={String(maximum / 1000)}
          onChange={(event) => setRange({ ...range, end: event.target.value })} /></label>
      </div>
    </section>
    <section className="panel">
      <div className="section-heading"><h2>記録イベント</h2>
        <span>{Math.max(0, cursor - first + 1)} / {Math.max(0, last - first + 1)} 件</span></div>
      {display.length ? <div className="table-wrap"><table>
        <thead><tr><th>実験</th><th>相対時刻</th><th>判定</th><th>種別</th><th>リクエスト</th><th>応答</th></tr></thead>
        <tbody>{display.map(({ lane, ms, record, session }) => <tr key={`${lane}-${record.seq}`}>
          <td><Chip tone={lane === "A" ? "info" : "warn"}>{lane}</Chip></td><td>{time(ms)}</td>
          <td className={`col-kind kind-${kindOf(record.verdict)}`}>{record.verdict && <><i aria-hidden="true" />{labelled(record.verdict.activity, shortLabels)}</>}</td><td>{record.kind}</td>
          <td>{record.request_id ? <a href={`/network?session=${session}&request=${record.request_id}`}>
            {record.data.method ?? ""} {record.data.route ?? `リクエスト ${record.seq}`}
          </a> : "—"}</td><td><HttpStatus value={record.data.status} /></td>
        </tr>)}</tbody>
      </table></div> : <p className="empty">{loading ? "記録を読み込んでいます。" : events.length ? "再生位置までのイベントはありません。" : "表示できる記録がありません。"}</p>}
    </section>
  </main>;
}

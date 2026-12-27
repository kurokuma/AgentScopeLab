import { memo, useCallback, useEffect, useRef, useState } from "react";
import type { RefObject } from "react";
import { api } from "./api";
import { active, final } from "./experiments";
import type { Session } from "./experiments";
import { Guide } from "./Guide";
import { RunSelect } from "./Research";
import { kinds, Scope } from "./Scope";
import type { Activity, Arrival } from "./Scope";
import { target, TransactionDetail } from "./Transaction";
import type { Observation } from "./Transaction";
import { activityLabels, clock, HttpStatus, labelled, pathLabels, SessionState } from "./ui";
import { kindOf, readable, reason, shortLabels } from "./verdict";

interface Filter { term: string; status: string; path_class: string; found: string }
interface Page { transactions: Observation[]; matched: number; more: boolean; latest: number }
interface Row extends Observation { fresh?: boolean }
interface Summary { requests: number; normal: number; exercise: number; activity: Activity | null }

const noFilter: Filter = { term: "", status: "", path_class: "", found: "" };
const pageSize = 100;
const liveLimit = 300;
const milliseconds = new Intl.DateTimeFormat("ja-JP", {
  hour: "2-digit", minute: "2-digit", second: "2-digit", fractionalSecondDigits: 3, timeZone: "Asia/Tokyo",
});

const RequestRow = memo(function RequestRow({ event, open, chosen }: { event: Row; open: (event: Observation) => void; chosen: boolean }) {
  const kind = kindOf(event.verdict), uri = target(event.data), text = readable(uri), query = text.indexOf("?");
  const agent = event.data.details?.request_headers?.find(([name]) => name.toLowerCase() === "user-agent")?.[1];
  return <tr className={`kind-${kind}${event.fresh ? " fresh" : ""}`} aria-selected={chosen} onClick={() => open(event)}>
    <td className="col-time"><button className="text-button" aria-label={`リクエスト ${event.seq} の詳細`} onClick={(click) => { click.stopPropagation(); open(event); }}>
      {event.data.received_at ? milliseconds.format(new Date(event.data.received_at)) : event.seq}</button></td>
    <td className="col-kind"><i aria-hidden="true" />{labelled(event.verdict?.activity ?? "browse", shortLabels)}</td>
    <td className="col-method">{event.data.method}</td>
    <td className="col-url" title={uri}>{query < 0 ? text : <>{text.slice(0, query)}<span className="query">{text.slice(query)}</span></>}</td>
    <td className="col-reason">{reason(event.verdict, event.data.details?.clues?.path_class)}</td>
    <td className="col-status"><HttpStatus value={event.data.status} /></td>
    <td className="col-took">{event.data.timed_ms} ms</td>
    <td className="col-agent" title={agent ?? undefined}>{agent ?? "—"}</td>
  </tr>;
});

/** Newest first. New records are spread over the time between two messages, so that they arrive one after another as they did. */
function useFeed(sessionId: string | undefined, live: boolean, filter: Filter, paused: RefObject<boolean>) {
  const [events, setEvents] = useState<Row[]>([]);
  const [page, setPage] = useState<{ matched: number; more: boolean }>();
  const [connected, setConnected] = useState(false);
  const [failed, setFailed] = useState(false);
  const [waiting, setWaiting] = useState(0);
  const [impact, setImpact] = useState<Observation>();
  const arrivals = useRef<Arrival[]>([]);
  const filtered = Object.values(filter).some(Boolean);
  const run = useRef(0);

  const load = useCallback((before?: number, limit = pageSize, chosen = filter) => {
    const params = new URLSearchParams({ limit: String(limit), term: chosen.term, path_class: chosen.path_class });
    if (chosen.found === "attack") params.set("attack_input", "true");
    else if (chosen.found) params.set("found", chosen.found);
    if (chosen.status) params.set("status", chosen.status);
    if (before) params.set("before_seq", String(before));
    return api<Page>(`/sessions/${sessionId}/transactions?${params}`);
  }, [sessionId, filter]);

  useEffect(() => {
    setImpact(undefined); arrivals.current = [];
    if (!sessionId) return;
    let current = true;
    void api<Page>(`/sessions/${sessionId}/transactions?found=impact&limit=1`)
      .then((found) => { if (current && found.transactions[0]) setImpact((value) => value ?? found.transactions[0]); }).catch(() => undefined);
    return () => { current = false; };
  }, [sessionId]);

  useEffect(() => {
    const current = ++run.current;
    setEvents([]); setPage(undefined); setConnected(false); setFailed(false); setWaiting(0);
    if (!sessionId) return;
    let retryId: number | undefined;
    let socket: WebSocket | undefined;
    let sequence = 0, newest = 0, last = 0, dropped = false;
    let queue: Array<{ due: number; event: Observation }> = [];
    const stale = () => current !== run.current;
    function connect() {
      const url = new URL(`/api/v1/live/${sessionId}?after_seq=${sequence}`, location.origin);
      url.protocol = url.protocol === "https:" ? "wss:" : "ws:";
      socket = new WebSocket(url);
      socket.onmessage = (message) => {
        if (stale()) return;
        const payload: { type: string; events?: Observation[] } = JSON.parse(message.data);
        if (payload.type === "ready") setConnected(true);
        if (payload.type !== "events" || !payload.events?.length) return;
        const added = payload.events.filter((event) => event.seq > sequence && event.kind === "http.completed");
        sequence = Math.max(sequence, payload.events[payload.events.length - 1].seq);
        const now = Date.now(), gap = Math.min(1000, Math.max(100, now - last)) / Math.max(1, added.length);
        last = now;
        added.forEach((event, index) => {
          const due = now + index * gap;
          arrivals.current.push({ at: due, kind: kindOf(event.verdict) });
          if (event.seq > newest) queue.push({ due, event });
          if (event.verdict?.activity === "impact") setImpact(event);
        });
        if (arrivals.current[0]?.at < now - 90_000) arrivals.current = arrivals.current.filter((item) => item.at > now - 70_000);
        if (added.length && !filtered) setPage((value) => value && { ...value, matched: value.matched + added.length });
        if (filtered) queue = [];
        else if (queue.length > liveLimit) { queue = queue.slice(-liveLimit); dropped = true; }
      };
      socket.onclose = () => {
        if (stale()) return;
        setConnected(false);
        retryId = window.setTimeout(connect, 1500);
      };
    }
    const release = window.setInterval(() => {
      if (paused.current) { setWaiting(queue.length); return; }
      setWaiting(0);
      const now = Date.now();
      let count = queue.findIndex((item) => item.due > now && !document.hidden);
      if (count < 0) count = queue.length;
      if (!count) return;
      const added = queue.splice(0, count).map(({ event }): Row => ({ ...event, fresh: true })).reverse();
      const gap = dropped;
      dropped = false;
      // Everything below a gap is left out; "load older" reads the records in between again.
      setEvents((value) => gap ? added : [...added, ...value].slice(0, liveLimit));
      setPage((value) => value && { ...value, more: value.more || value.matched > liveLimit });
    }, 80);
    load().then((first) => {
      if (stale()) return;
      sequence = first.latest; newest = filtered ? Infinity : first.transactions[0]?.seq ?? 0;
      setEvents(first.transactions); setPage({ matched: first.matched, more: first.more });
      if (live) connect();
    }).catch(() => { if (!stale()) setFailed(true); });
    return () => { run.current++; clearTimeout(retryId); clearInterval(release); socket?.close(); };
  }, [sessionId, live, load, filtered, paused]);

  async function loadOlder() {
    const current = run.current;
    const older = await load(events[events.length - 1]?.seq);
    if (current !== run.current) return;
    setEvents((value) => [...value, ...older.transactions]);
    setPage((value) => value && { ...value, more: older.more });
  }
  return { events, page, connected, failed, filtered, waiting, impact, arrivals, loadOlder };
}

/** The totals of the experiment. The slower the answer, the longer the pause before the next question. */
function useSummary(sessionId: string | undefined, live: boolean) {
  const [summary, setSummary] = useState<Summary>();
  useEffect(() => setSummary(undefined), [sessionId]);
  useEffect(() => {
    if (!sessionId) return;
    let timer = 0, current = true;
    async function ask() {
      const begin = performance.now();
      const value = await api<Summary>(`/sessions/${sessionId}/overview`).catch(() => undefined);
      if (!current) return;
      if (value) setSummary(value);
      if (live) timer = window.setTimeout(ask, Math.max(2000, 10 * (performance.now() - begin)));
    }
    void ask();
    return () => { current = false; clearTimeout(timer); };
  }, [sessionId, live]);
  return summary;
}

function Rate({ arrivals, live, activity, total }: { arrivals: RefObject<Arrival[]>; live: boolean; activity?: Activity | null; total: number }) {
  const [recent, setRecent] = useState(0);
  useEffect(() => {
    if (!live) return;
    const timer = window.setInterval(() => {
      const now = Date.now();
      setRecent(arrivals.current.filter((item) => item.at <= now && item.at > now - 5000).length / 5);
    }, 400);
    return () => clearInterval(timer);
  }, [arrivals, live]);
  const seconds = activity ? Math.max(1, (Date.parse(activity.end) - Date.parse(activity.start)) / 1000) : 0;
  const value = live ? recent : seconds ? total / seconds : 0;
  return <div className="rate"><strong>{value.toFixed(1)}</strong> 件/秒<small>{live ? "直近 5 秒の平均" : "実験全体の平均"}</small></div>;
}

function TransactionFilter({ initial, apply }: { initial: Filter; apply: (filter: Filter) => void }) {
  const [draft, setDraft] = useState(initial);
  return <form className="actions" role="search" aria-label="HTTP 通信の絞り込み" onSubmit={(event) => { event.preventDefault(); apply({ ...draft, term: draft.term.trim() }); }}>
    <label>URL・メソッド・リクエスト ID<input value={draft.term} maxLength={8192} onChange={(event) => setDraft({ ...draft, term: event.target.value })} /></label>
    <label>判定<select value={draft.found} onChange={(event) => setDraft({ ...draft, found: event.target.value })}>
      <option value="">すべて</option><option value="attack">攻撃の型を含む入力</option><option value="blocked">WAF が遮断</option>
      <option value="impact">影響を確認</option><option value="decoy">おとりが応答</option>
    </select></label>
    <label>応答<select value={draft.status} onChange={(event) => setDraft({ ...draft, status: event.target.value })}>
      <option value="">すべて</option>{[2, 3, 4, 5].map((value) => <option key={value} value={value}>{value}xx</option>)}
    </select></label>
    <label>パスの分類<select value={draft.path_class} onChange={(event) => setDraft({ ...draft, path_class: event.target.value })}>
      <option value="">すべて</option>{Object.entries(pathLabels).map(([value, name]) => <option key={value} value={value}>{name}</option>)}
    </select></label>
    <button>絞り込む</button>
    <button type="button" className="quiet" onClick={() => { setDraft(noFilter); apply(noFilter); }}>条件を消す</button>
  </form>;
}

export function Traffic() {
  const requested = new URLSearchParams(location.search);
  const [sessions, setSessions] = useState<Session[]>();
  const [selectedId, setSelected] = useState(requested.get("session") ?? "");
  const [detail, setDetail] = useState<Observation>();
  const [filter, setFilter] = useState({ ...noFilter, term: requested.get("term") ?? "" });
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [held, setHeld] = useState(false);
  const paused = useRef(false);
  const list = useRef<HTMLDivElement>(null);
  const scrolled = useRef(false);

  useEffect(() => {
    const identifier = new URLSearchParams(location.search).get("request");
    if (identifier) api<{ transaction: Observation & { session_id: string } }>(`/requests/${identifier}`).then(({ transaction }) => {
      setSelected(transaction.session_id); setDetail(transaction);
    }).catch(() => setError("指定されたリクエストを取得できませんでした。"));
  }, []);
  useEffect(() => {
    let current = true;
    const poll = () => api<Session[]>("/sessions").then((rows) => {
      if (!current) return;
      setSessions(rows); setError("");
      if (!new URLSearchParams(location.search).get("request")) setSelected((value) => value || (rows.find(active) ?? rows[0])?.id || "");
    }).catch(() => { if (current) setError("実験の状態を取得できませんでした。"); });
    void poll();
    const timer = window.setInterval(poll, 2000);
    return () => { current = false; clearInterval(timer); };
  }, []);

  const selected = sessions?.find((row) => row.id === selectedId);
  const running = sessions?.find(active);
  const live = Boolean(selected) && !final(selected!);
  const { events, page, connected, failed, filtered, waiting, impact, arrivals, loadOlder } = useFeed(selectedId || undefined, live, filter, paused);
  const summary = useSummary(selectedId || undefined, live);
  const lanes = summary?.activity?.lanes;
  const total = (kind: string) => kind === "normal" ? (summary?.normal ?? 0) + (summary?.exercise ?? 0)
    : lanes?.[kind]?.reduce((sum, value) => sum + value, 0) ?? 0;

  const settle = (manual: boolean) => { setHeld(manual); paused.current = manual || scrolled.current; };
  function choose(id: string) {
    setDetail(undefined); setSelected(id); setFilter(noFilter); scrolled.current = false; settle(false);
    history.replaceState(null, "", id ? `/traffic?session=${id}` : "/traffic");
  }
  const open = useCallback((event: Observation) => setDetail(event), []);
  const close = useCallback(() => setDetail(undefined), []);

  return <main className="workspace">
    <div className="page-heading"><h1>HTTP 通信</h1><div className="actions">
      {selected && <SessionState state={selected.state} />}
      <RunSelect runs={sessions ?? []} value={selectedId} select={choose} title="実験" /></div></div>
    <Guide />
    {error && <p role="alert" className="error">{error}</p>}
    {running && running.id !== selectedId && <p className="notice">記録中の実験があります。<button className="text-button" onClick={() => choose(running.id)}>受信をライブで見る</button></p>}
    {sessions && !sessions.length && <p className="empty">まだ実験がありません。<a href="/sessions">セッション</a>で記録を始めてください。</p>}
    {selected && <section className="monitor" aria-label="受信モニター">
      <header>
        <span className={`beacon${live && connected && selected.state === "RUNNING" ? " on" : ""}`}><i aria-hidden="true" />{
          !live ? "保存済みの記録" : selected.state === "DRAFT" ? "開始前" : connected ? "受信中" : "接続待ち"}</span>
        <Rate arrivals={arrivals} live={live} activity={summary?.activity} total={summary?.requests ?? 0} />
        <nav><a href={`/sessions?session=${selected.id}`}>{live ? "停止・管理" : "出力・管理"}</a><a href={`/overview?session=${selected.id}`}>攻撃の全体像</a></nav>
      </header>
      <Scope arrivals={arrivals} live={live} activity={summary?.activity} />
      <dl className="tally">{[...kinds].reverse().map((kind) => <div key={kind} className={`kind-${kind}${total(kind) ? "" : " zero"}`}>
        <dt><i aria-hidden="true" />{activityLabels[kind]}</dt><dd>{summary ? total(kind).toLocaleString() : "—"}</dd></div>)}</dl>
      {impact && <button key={impact.request_id} className="impact-line" onClick={() => setDetail(impact)}>
        <strong>最新の影響</strong><span>{clock(impact.data.received_at)}</span><span>{reason(impact.verdict)}</span><span className="impact-url">{impact.data.method} {readable(target(impact.data))}</span></button>}
      <details open={filtered || (!live && innerWidth > 820)}><summary>絞り込み</summary><TransactionFilter key={selectedId} initial={filter} apply={setFilter} /></details>
      <div className="stream-bar">
        <span>{page && <>{filtered ? "条件に一致 " : "全 "}{page.matched.toLocaleString()} 件中 {events.length.toLocaleString()} 件を表示</>}</span>
        {filtered && live && <span>絞り込み中は一覧に新着を足しません</span>}
        {live && !filtered && <span className="actions">
          {waiting > 0 && <button className="primary" onClick={() => { list.current?.scrollTo({ top: 0 }); scrolled.current = false; settle(false); }}>
            新着 {waiting >= liveLimit ? `${liveLimit} 件以上` : `${waiting} 件`}を表示</button>}
          <button aria-pressed={held} onClick={() => settle(!held)}>{held ? "再開" : "一時停止"}</button></span>}
      </div>
      {failed && <p className="error" role="alert">リクエストを取得できませんでした。</p>}
      {events.length ? <div className="stream" ref={list} onScroll={(event) => { scrolled.current = event.currentTarget.scrollTop > 40; settle(held); }}><table>
        <thead><tr><th className="col-time">時刻</th><th className="col-kind">判定</th><th className="col-method">メソッド</th><th className="col-url">URL</th><th className="col-reason">手がかり</th>
          <th className="col-status">応答</th><th className="col-took">所要時間</th><th className="col-agent">User-Agent</th></tr></thead>
        <tbody>{events.map((event) => <RequestRow key={event.seq} event={event} open={open} chosen={event.request_id === detail?.request_id} />)}</tbody>
      </table></div> : page && <p className="idle">{filtered ? "条件に一致するリクエストはありません。"
        : selected.state === "DRAFT" ? <>まだ始まっていません。<a href={`/sessions?session=${selected.id}`}>セッション</a>で「開始」を押してください。</>
          : live ? <>http://{location.hostname}:8080/ へのリクエストを待っています<i className="cursor" aria-hidden="true" /></> : "この実験の HTTP 通信はありません。"}</p>}
      {page?.more && events.length > 0 && <button disabled={busy} onClick={() => {
        setBusy(true);
        if (live) settle(true); // New rows would push out the older ones that were asked for.
        void loadOlder().catch(() => setError("過去のリクエストを取得できませんでした。")).finally(() => setBusy(false));
      }}>過去のリクエストを読み込む</button>}
    </section>}
    {detail && <TransactionDetail sessionId={selectedId} observation={detail} close={close} />}
  </main>;
}

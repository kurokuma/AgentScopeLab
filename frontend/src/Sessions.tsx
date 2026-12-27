import { useCallback, useEffect, useRef, useState } from "react";
import { api, ApiError } from "./api";
import type { Identity } from "./api";
import { active, final, timestamp } from "./experiments";
import type { Session } from "./experiments";
import { Guide } from "./Guide";
import { Icon, SessionState } from "./ui";
import { captureStates } from "./Network";

type Format = "zip" | "jsonl" | "csv" | "har" | "parquet";

interface Job {
  state: "queued" | "running" | "succeeded" | "failed";
  download?: string;
  error?: string;
}

interface CollectionQuality {
  outside_session: number;
  unreadable_records: number;
  collector_ready: boolean;
}

const defaultCapture = {
  enabled: false, interface: "any", client: "", server: "", segment_seconds: 15, segment_mib: 8,
  max_mib: 64, minimum_free_mib: 128, retention_hours: 0, ring: false, ports: [8080, 8443],
};
const captureFields = [
  ["segment_seconds", "分割時間（秒）", 2, 300], ["segment_mib", "分割容量（MiB）", 1, 32],
  ["max_mib", "容量上限（MiB）", 2, 256], ["minimum_free_mib", "必要空き容量（MiB）", 16, 1048576],
  ["retention_hours", "保持期間（時間、0 は無期限）", 0, 168],
] as const;

function wait(ms: number): Promise<void> {
  return new Promise((resolve) => window.setTimeout(resolve, ms));
}

interface Impact {
  transactions: number; annotations: number; exports: number; evaluations: number; analyses: number; labels: number; repeats: number;
}

export function Sessions({ user }: { user: Identity }) {
  const [sessions, setSessions] = useState<Session[]>([]);
  const [selectedId, select] = useState<string | undefined>(new URLSearchParams(location.search).get("session") ?? undefined);
  const [session, setSession] = useState<Session>();
  const [quality, setQuality] = useState<CollectionQuality>();
  const [format, setFormat] = useState<Format>("zip");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [download, setDownload] = useState<{ path: string; sessionId: string; format: Format }>();
  const [capture, setCapture] = useState(defaultCapture);
  const revision = useRef(0);
  const latest = useRef<() => Promise<void>>(undefined);
  const refresh = useCallback(async () => {
    const next = ++revision.current;
    const [rows, counters] = await Promise.all([
      api<Session[]>("/sessions"),
      api<CollectionQuality>("/collection/quality"),
    ]);
    if (next !== revision.current) return;
    setSessions(rows);
    setQuality(counters);
    if (!selectedId) {
      select(rows.find(active)?.id ?? rows[0]?.id);
    }
    if (selectedId) {
      const current = await api<Session>(`/sessions/${selectedId}`);
      if (next === revision.current) setSession(current);
    }
  }, [selectedId]);

  useEffect(() => { latest.current = refresh; }, [refresh]);
  useEffect(() => {
    const poll = () => void refresh().catch(() => setError("セッションの状態を取得できませんでした。"));
    poll();
    const timer = window.setInterval(poll, 1500);
    return () => {
      clearInterval(timer);
      revision.current++;
    };
  }, [refresh]);

  const selected = session?.id === selectedId ? session : sessions.find((row) => row.id === selectedId);
  const running = sessions.find(active);
  const canOperate = user.role === "admin";

  function write<T>(path: string, data?: object): Promise<T> {
    return api<T>(path, {
      method: "POST",
      body: data === undefined ? undefined : JSON.stringify(data),
      headers: {
        "Content-Type": "application/json",
        "Idempotency-Key": crypto.randomUUID(),
        "X-CSRF-Token": user.csrf_token,
      },
    });
  }

  async function waitForJob(id: string) {
    const deadline = Date.now() + 110000;
    while (Date.now() < deadline) {
      const job = await api<Job>(`/jobs/${id}`);
      if (job.state === "succeeded") return job;
      if (job.state === "failed") throw new Error(job.error ?? "job_failed");
      await wait(400);
    }
    throw new Error("job_timeout");
  }

  async function stop(current: Session) {
    const response = await write<{ job_id: string }>(`/sessions/${current.id}/stop`);
    await waitForJob(response.job_id);
  }

  async function action(run: () => Promise<void>) {
    setBusy(true);
    setError("");
    setNotice("");
    try {
      await run();
      if (latest.current) await latest.current();
    } catch (cause) {
      if (cause instanceof ApiError && cause.status === 409) setError("セッションの状態が変わりました。表示を確認して再試行してください。");
      else if (cause instanceof Error && cause.message === "job_timeout") setError("処理を待機しています。ジョブの結果は画面で確認できます。");
      else setError("操作に失敗しました。接続と権限を確認してください。");
    } finally {
      setBusy(false);
    }
  }

  async function remove(target: Session) {
    const impact = await api<Impact>(`/sessions/${target.id}/deletion`);
    const parts = [`HTTP 通信 ${impact.transactions} 件`, impact.annotations && `注釈 ${impact.annotations} 件`, impact.labels && "登録した正解",
      impact.exports && `作成済みの出力 ${impact.exports} 件`, impact.evaluations && `この実験を使った盲検評価 ${impact.evaluations} 件`,
      impact.analyses && `この実験を使った行動分析 ${impact.analyses} 件`].filter(Boolean);
    if (!window.confirm(`実験 ${target.id.slice(0, 8)} を完全に削除します。元に戻せません。\n\n削除するもの:\n・${parts.join("\n・")}\n・この実験の PCAPNG と索引\n\n${
      impact.repeats ? `再実験 ${impact.repeats} 件は残ります。\n` : ""}他の実験と監査記録は残ります。`)) return;
    await api(`/sessions/${target.id}`, { method: "DELETE", body: JSON.stringify({ confirm_id: target.id }),
      headers: { "Content-Type": "application/json", "X-CSRF-Token": user.csrf_token } });
    setSession(undefined); select(undefined);
    history.replaceState(null, "", location.pathname);
    setNotice(`実験 ${target.id.slice(0, 8)} を削除しました。`);
  }

  function choose(id: string) {
    select(id);
    history.replaceState(null, "", `/sessions?session=${id}`);
  }

  return <main className="workspace">
    <div className="page-heading">
      <h1>セッション</h1>
      {canOperate && <div className="actions">
        <button className="primary" disabled={busy} onClick={() => void action(async () => {
          if (running) await stop(running);
          choose((await write<Session>("/sessions", capture.enabled ? {
            capture: { ...capture, client: capture.client || null, server: capture.server || null },
          } : {})).id);
        })}>新規セッション</button>
        <button disabled={busy} onClick={() => {
          if (window.confirm("やられサイトの商品データを初期状態に戻します。観測履歴は保持します。")) {
            void action(async () => {
              if (running) await stop(running);
              await write("/environments/default/reset", { scope: "target" });
              setNotice("次のやられサイトへのアクセスで初期状態を適用します。");
            });
          }
        }}>やられサイトを初期化</button>
      </div>}
    </div>
    <Guide />
    {error && <p role="alert" className="error">{error}</p>}
    {notice && <p className="notice" role="status">{notice}</p>}
    {canOperate && <details className="panel">
      <summary>新規セッションのパケット取得</summary>
      <p className="muted">通常は不要です。Wireshark で通信を詳しく調べたいときだけ有効にし、攻撃する端末の IP アドレスを入力します。</p>
      <label className="check-label"><input type="checkbox" checked={capture.enabled}
        onChange={(event) => setCapture({ ...capture, enabled: event.target.checked })} />PCAPNG を取得する</label>
      {capture.enabled && <div className="capture-fields">
        <label>インターフェース<input value={capture.interface}
          onChange={(event) => setCapture({ ...capture, interface: event.target.value })} /></label>
        <label>許可端末の IPv4<input value={capture.client}
          onChange={(event) => setCapture({ ...capture, client: event.target.value.trim() })} /></label>
        <label>取得先 IPv4（ホスト取得時は必須）<input value={capture.server}
          onChange={(event) => setCapture({ ...capture, server: event.target.value.trim() })} /></label>
        <label>対象ポート<select value={capture.ports.join(",")}
          onChange={(event) => setCapture({ ...capture, ports: event.target.value.split(",").map(Number) })}>
          <option value="8080,8443">HTTP と HTTPS</option><option value="8080">HTTP 8080</option><option value="8443">HTTPS 8443</option>
        </select></label>
        {captureFields.map(([key, title, min, max]) => <label key={key}>{title}
          <input type="number" min={min} max={max} value={capture[key]}
            onChange={(event) => setCapture({ ...capture, [key]: event.target.valueAsNumber || min })} />
        </label>)}
        <label className="check-label"><input type="checkbox" checked={capture.ring}
          onChange={(event) => setCapture({ ...capture, ring: event.target.checked })} />上限で古い分割を上書き</label>
      </div>}
    </details>}
    <div className="session-grid">
      <section className="panel session-list" aria-labelledby="session-list-title">
        <h2 id="session-list-title">実験履歴</h2>
        {sessions.length ? <ul>{sessions.map((item) => <li key={item.id}>
          <button type="button" aria-pressed={selectedId === item.id} onClick={() => choose(item.id)}>
            <span className="mono">{item.id.slice(0, 8)}</span><SessionState state={item.state} />
            <small>{item.configuration?.demo ? "デモ · " : ""}{timestamp(item.created_at)} JST</small>
          </button>
        </li>)}</ul> : <p className="empty">実験はまだありません。</p>}
      </section>
      <section className="panel" aria-labelledby="selected-session-title">
        <div className="section-heading">
          <h2 id="selected-session-title" className={selected && "mono"}>{selected ? selected.id.slice(0, 8) : "実験を選択"}</h2>
          {selected && <div className="actions"><SessionState state={selected.state} />
          </div>}
        </div>
        {selected && <>
          <dl className="metrics">
            <div><dt>開始（JST）</dt><dd>{timestamp(selected.started_at)}</dd></div>
            <div><dt>終了（JST）</dt><dd>{timestamp(selected.ended_at)}</dd></div>
            <div><dt>受付</dt><dd>{selected.quality.admitted ?? "—"}</dd></div>
            <div><dt>保存</dt><dd>{selected.quality.saved ?? "—"}</dd></div>
            <div><dt>未完了</dt><dd>{selected.quality.pending ?? "—"}</dd></div>
            <div><dt>対象外の通信</dt><dd>{quality?.outside_session ?? "—"}</dd></div>
            <div><dt>読取不能</dt><dd>{quality?.unreadable_records ?? "—"}</dd></div>
            <div><dt>HTTP 収集器</dt><dd>{quality ? (quality.collector_ready ? "受付可" : "準備中") : "—"}</dd></div>
            <div><dt>PCAPNG</dt><dd>{captureStates[selected.quality.packet_capture?.state ?? ""] ?? selected.quality.packet_capture?.state ?? "—"}</dd></div>
          </dl>
          {selected.state === "DRAFT" ? <p className="muted">「開始」を押すと記録が始まります。それまでのリクエストは、この実験には入りません。</p>
            : <nav className="link-grid" aria-label="この実験を調べる">
              <a className="button" href={`/traffic?session=${selected.id}`}><Icon name="swap" />{active(selected) ? "受信をライブで見る" : "HTTP 通信を見る"}</a>
              <a className="button" href={`/overview?session=${selected.id}`}><Icon name="route" />攻撃の全体像</a>
              <a className="button" href={`/timeline?session=${selected.id}`}><Icon name="timeline" />多層タイムライン</a>
              <a className="button" href={`/network?session=${selected.id}`}><Icon name="network" />パケットと接続</a>
            </nav>}
          {selected.quality.packet_capture?.reason && <p className="error">取得結果 {selected.quality.packet_capture.reason}</p>}
          {selected.quality.reason && <p className="error">{selected.quality.reason === "drain_timeout" ? "未完了の通信を残して停止しました。" : "管理系の再起動により記録を中断しました。"}</p>}
          {canOperate && <div className="actions">
            {selected.state === "DRAFT" && <button className="primary" disabled={busy || Boolean(running) || !quality?.collector_ready} onClick={() => void action(async () => {
              await write(`/sessions/${selected.id}/start`);
            })}>開始</button>}
            {selected.state === "RUNNING" && <button className="primary" disabled={busy} onClick={() => void action(() => stop(selected))}>停止して保存</button>}
            {(final(selected) || selected.state === "RUNNING") && <button disabled={busy} onClick={() => void action(async () => {
              if (selected.state === "RUNNING") await stop(selected);
              choose((await write<Session>(`/sessions/${selected.id}/repeat`)).id);
              setNotice("元の記録を保持し、同じ初期条件で新しい実験を開始しました。");
            })}>初期化して再実験</button>}
            {final(selected) && <>
              <label>出力形式<select value={format} onChange={(event) => setFormat(event.target.value as Format)}>
                <option value="zip">ZIP</option><option value="jsonl">JSONL</option><option value="csv">CSV</option>
                <option value="har">HAR</option><option value="parquet">Parquet</option>
              </select></label>
              <button disabled={busy} onClick={() => void action(async () => {
                const { job_id } = await write<{ job_id: string }>("/exports", { session_id: selected.id, format });
                const job = await waitForJob(job_id);
                if (!job.download) throw new Error("download_unavailable");
                setDownload({ path: job.download, sessionId: selected.id, format });
              })}>出力を作成</button>
              {download?.sessionId === selected.id && <a className="button" href={download.path}>{download.format.toUpperCase()} をダウンロード</a>}
            </>}
            {(final(selected) || selected.state === "DRAFT") && <button className="danger" disabled={busy}
              onClick={() => void action(() => remove(selected))}>履歴を削除</button>}
          </div>}
        </>}
      </section>
    </div>
  </main>;
}

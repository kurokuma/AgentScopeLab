import { useEffect, useState } from "react";
import { api, failed } from "./api";
import type { Identity } from "./api";
import { Guide } from "./Guide";
import { Chip } from "./ui";
import type { Tone } from "./ui";

type State = "DRAFT" | "PREPARING" | "RUNNING" | "DRAINING" | "SEALED" | "INCOMPLETE";
interface Run { id: string; state: State; created_at: string }
interface CaptureStatus {
  state: string; reason?: string; observation_point?: string; interface?: string; frames?: number;
  truncated_frames?: number; kernel_drops?: number | null; bytes?: number; file_count?: number;
  clock_offset_us?: number | null; ring_overwritten?: boolean; index_reason?: string;
  indexed_limited?: boolean; first_us?: number | null; last_us?: number | null;
  excluded_file_ids?: number[]; storage_limit_mib?: number; retention_hours?: number; quality?: string | null;
  correlation?: Record<string, number>;
}
interface Connection {
  stream: number; client: string; server: string; client_port: number; server_port: number; frames: number; retransmissions: number;
  fin_count: number; reset_count: number; tls_seen: number; tls_version: string | null; alpn: string | null;
  first_us: number; last_us: number; ttl: number | null; tcp_window: number | null; rtt_us: number | null;
  ja3: string | null; ja4: string | null; bytes_to_server: number; bytes_to_client: number;
  mss: number | null; window_scale: number | null; sack_permitted: number | null;
  tcp_timestamps: number | null; alpn_offered: string | null;
}
interface FrameRef { file_id: number; frame: number; merged_frame: number; at_us: number; role: string }
interface Frame {
  file_id: number; frame: number; number: number; time_us: number; stream: number | null;
  source: string | null; destination: string | null; source_port: number | null; destination_port: number | null;
  wire_bytes: number; captured_bytes: number; ttl: number | null; tcp_window: number | null;
  syn: number; fin: number; reset: number; retransmission: number; tls_version: string | null;
  http_status: number | null; http2_streams: string | null;
}
interface NetworkPage {
  capture: CaptureStatus; total_connections: number | null; connections: Connection[];
  files: Array<{ordinal: number; filename: string; bytes: number; frames: number | null; availability: string}>;
}
interface Link { frame_availability: string; reason: string | null; stream: number | null; frames: FrameRef[] }
type ExtractMode = "request" | "stream" | "range" | "around_request";

const confidence: Record<string, string> = {
  exact: "リクエストを特定", candidate: "候補", connection_only: "接続のみ",
  unmatched: "対応なし", not_collected: "未取得",
};
const confidenceTones: Record<string, Tone> = { exact: "good", candidate: "warn", connection_only: "info" };
const reasons: Record<string, string> = {
  ingress_response_id_and_http_pair: "入口が発行した応答 ID と HTTP のリクエスト・応答が一致",
  encrypted_payload: "TLS 区間に HTTP の境界は現れません",
  multiplexed_or_unsupported_protocol: "多重化・未対応のためリクエストの境界は不明",
  multiple_connection_generations: "同じ 5 タプルに複数の接続候補",
  capture_tuple_or_window_missing: "取得範囲内に接続の候補がありません",
  tuple_and_time_only: "接続と時刻による候補",
  ingress_endpoint_unavailable: "入口の接続情報が未取得",
  recorder_unavailable: "取得ワーカーに接続できません",
  no_capture_file: "PCAPNG を作成できませんでした",
  insufficient_space: "空き容量不足で取得を停止",
  session_capacity: "セッションの容量上限で取得を停止",
  packet_decode_failed: "パケットの解析に失敗",
  recorder_start_timeout: "取得準備が時間内に完了しませんでした",
};
export const captureStates: Record<string, string> = {
  pending: "準備待ち", starting: "準備中", recording: "取得中", closed: "保存済み",
  unavailable: "利用不可", not_requested: "未指定", expired: "保存期限切れ",
};
const qualityLabels: Record<string, string> = { usable: "利用可", attention: "要注意", unavailable: "利用不可" };

function displayUs(microseconds: number) {
  const first = new Date(Math.floor(microseconds / 1000)).toISOString().slice(0, -1);
  return `${first}${String(microseconds % 1000).padStart(3, "0")}Z`;
}

export function Network({ user }: {user: Identity}) {
  const params = new URLSearchParams(location.search);
  const requestId = params.get("request");
  const [runs, setRuns] = useState<Run[]>([]);
  const [session, setSession] = useState(params.get("session") || "");
  const [page, setPage] = useState<NetworkPage>();
  const [link, setLink] = useState<Link>();
  const [connection, selectConnection] = useState<number>();
  const [packetFrames, setPacketFrames] = useState<Frame[]>([]);
  const [detail, setDetail] = useState<Frame>();
  const [offset, setOffset] = useState(0);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [range, setRange] = useState({ start: "", end: "" });
  const [copy, setCopy] = useState("");
  const activeRequest = params.get("session") === session ? requestId : null;
  const canExtract = user.role === "admin" && page?.capture.state === "closed";
  const status = page?.capture;
  const selectedConnection = page?.connections.find((row) => row.stream === connection);

  useEffect(() => {
    api<Run[]>("/sessions").then((rows) => {
      setRuns(rows);
      if (!session && rows.length) setSession(rows[0].id);
    }).catch(() => setError("実験履歴を取得できませんでした。"));
  }, [session]);

  useEffect(() => {
    if (!session) return;
    let cancelled = false;
    const refresh = () => Promise.all([
      api<NetworkPage>(`/sessions/${session}/network?offset=${offset}`),
      activeRequest ? api<Link>(`/requests/${activeRequest}`) : Promise.resolve(undefined),
    ]).then(([data, request]) => {
      if (cancelled) return;
      setPage(data);
      setLink(request);
    }).catch(() => { if (!cancelled) setError("パケット情報を取得できませんでした。"); });
    void refresh();
    const interval = window.setInterval(refresh, 3500);
    return () => { cancelled = true; clearInterval(interval); };
  }, [session, offset, activeRequest]);

  useEffect(() => {
    setPacketFrames([]);
    if (!session || connection === undefined) return;
    let cancelled = false;
    api<{frames: Frame[]}>(`/sessions/${session}/network/frames?stream=${connection}`).then((result) => {
      if (!cancelled) setPacketFrames(result.frames);
    }).catch(() => { if (!cancelled) setError("フレームを取得できませんでした。"); });
    return () => { cancelled = true; };
  }, [session, connection]);

  async function show(fileId: number, frame: number) {
    try {
      setDetail(await api<Frame>(`/sessions/${session}/network/files/${fileId}/frames/${frame}`));
    } catch {
      setError("フレームの詳細を取得できませんでした。");
    }
  }

  async function extract(mode: ExtractMode) {
    if (!window.confirm("生のパケットを出力します。選択した区間には別のリクエストや秘密情報が含まれる場合があります。")) return;
    setBusy(true);
    setError("");
    try {
      const payload = { mode, confirm_raw: true,
        ...(mode === "request" || mode === "around_request" ? { request_id: activeRequest } : {}),
        ...(mode === "stream" ? { stream: connection ?? link?.stream } : {}),
        ...(mode === "range" ? { start: new Date(range.start).toISOString(), end: new Date(range.end).toISOString() } : {}),
      };
      const response = await fetch(`/api/v1/sessions/${session}/network/extract`, {
        method: "POST", headers: { "Content-Type": "application/json", "X-CSRF-Token": user.csrf_token },
        credentials: "same-origin", body: JSON.stringify(payload),
      });
      if (!response.ok) throw failed(response);
      const url = URL.createObjectURL(await response.blob());
      const save = document.createElement("a");
      save.href = url;
      save.download = `${session}-selected-pcapng.zip`;
      save.click();
      setTimeout(() => URL.revokeObjectURL(url), 30000);
    } catch {
      setError("PCAPNG を抽出できませんでした。保存期限と選択範囲を確認してください。");
    } finally {
      setBusy(false);
    }
  }

  async function copyFilter(value: string) {
    setCopy(value);
    try { await navigator.clipboard.writeText(value); } catch { /* The visible filter can be selected manually. */ }
  }

  return <main className="workspace">
    <div className="page-heading"><h1>パケットと接続</h1>
      <label>実験<select value={session} onChange={(event) => {
        setSession(event.target.value); setPage(undefined); setLink(undefined); setDetail(undefined); selectConnection(undefined); setOffset(0); setCopy("");
      }}>
        <option value="">セッションを選択</option>
        {runs.map((run) => <option key={run.id} value={run.id}>{run.id.slice(0, 8)} · {new Date(run.created_at).toLocaleString("ja-JP")}</option>)}
      </select></label>
    </div>
    <Guide />
    {error && <p role="alert" className="error">{error}</p>}
    {!session && <p className="empty">右上の一覧から実験を選ぶと、取得品質と接続を表示します。</p>}
    {status && <section className="panel">
      <h2>取得品質</h2>
      <dl className="metrics">
        <div><dt>状態</dt><dd>{captureStates[status.state] ?? status.state}</dd></div>
        <div><dt>取得点</dt><dd>{status.observation_point === "ingress_namespace" ? "入口コンテナ" : status.observation_point === "linux_host" ? "Linux ホスト" : "—"}</dd></div>
        <div><dt>NIC</dt><dd>{status.interface ?? "—"}</dd></div>
        <div><dt>ファイル</dt><dd>{status.file_count ?? "—"}</dd></div>
        <div><dt>取得容量</dt><dd>{status.bytes === undefined ? "—" : `${Math.round(status.bytes / 1024)} KiB`}</dd></div>
        <div><dt>上限 / 保持</dt><dd>{status.storage_limit_mib == null ? "—" : `${status.storage_limit_mib} MiB / ${status.retention_hours ? `${status.retention_hours} 時間` : "無期限"}`}</dd></div>
        <div><dt>分析品質</dt><dd>{status.quality ? qualityLabels[status.quality] : "—"}</dd></div>
        <div><dt>フレーム</dt><dd>{status.frames ?? "—"}</dd></div>
        <div><dt>欠損（カーネル）</dt><dd>{status.kernel_drops ?? "計測なし"}</dd></div>
        <div><dt>切り詰め</dt><dd>{status.truncated_frames ?? "—"}</dd></div>
        <div><dt>時計ずれ</dt><dd>{status.clock_offset_us == null ? "計測なし" : `${status.clock_offset_us} µs`}</dd></div>
        {Object.entries(status.correlation ?? {}).map(([key, count]) =>
          <div key={key}><dt>{confidence[key]}</dt><dd>{count}</dd></div>)}
      </dl>
      {status.reason && <p role="status">{reasons[status.reason] ?? status.reason}</p>}
      {status.index_reason && <p role="status">{reasons[status.index_reason] ?? status.index_reason}</p>}
      {status.ring_overwritten && <p>リングバッファで過去の分割ファイルが上書きされています。</p>}
      {status.indexed_limited && <p>解析上限を超えたフレームは索引に含まれていません。</p>}
      {status.excluded_file_ids?.length ? <p>利用できない分割ファイル {status.excluded_file_ids.join(", ")}</p> : null}
    </section>}
    {activeRequest && link && <section className="panel">
      <div className="section-heading"><h2>HTTP 通信の関連フレーム</h2><Chip tone={confidenceTones[link.frame_availability]}>{confidence[link.frame_availability]}</Chip></div>
      <p>{link.reason ? reasons[link.reason] ?? link.reason : "リクエストに対応するフレームは取得されていません。"}</p>
      <div className="actions">{link.frames.map((ref) =>
        <button key={ref.merged_frame} onClick={() => void show(ref.file_id, ref.frame)}>ファイル {ref.file_id} · フレーム {ref.frame}</button>)}
        {link.stream !== null && <button onClick={() => selectConnection(link.stream ?? undefined)}>TCP ストリームを表示</button>}
      </div>
      {canExtract && <div className="actions">
        <button disabled={busy || !link.frames.length} onClick={() => void extract("request")}>関連フレームを抽出</button>
        <button disabled={busy} onClick={() => void extract("around_request")}>前後 30 秒を抽出</button>
      </div>}
    </section>}
    {detail && <section className="panel" aria-label="フレーム詳細">
      <div className="section-heading"><h2>ファイル {detail.file_id} · フレーム {detail.frame}</h2>
        <button onClick={() => setDetail(undefined)}>閉じる</button></div>
      <dl className="metrics">
        <div><dt>時刻（UTC）</dt><dd>{displayUs(detail.time_us)}</dd></div>
        <div><dt>送信元 → 宛先</dt><dd className="mono">{detail.source}:{detail.source_port} → {detail.destination}:{detail.destination_port}</dd></div>
        <div><dt>取得長 / 線上長</dt><dd>{detail.captured_bytes} / {detail.wire_bytes} B</dd></div>
        <div><dt>TCP ストリーム</dt><dd>{detail.stream ?? "—"}</dd></div>
        <div><dt>TTL / Window</dt><dd>{detail.ttl ?? "—"} / {detail.tcp_window ?? "—"}</dd></div>
        <div><dt>HTTP/2 ストリーム</dt><dd>{detail.http2_streams ?? "—"}</dd></div>
      </dl>
      <button onClick={() => void copyFilter(`frame.number == ${detail.frame}`)}>元ファイル用フィルタをコピー</button>
    </section>}
    {page?.files.length ? <section className="panel">
      <h2>分割ファイル</h2>
      <ul className="plain-list">{page.files.map((file) => <li key={file.ordinal}>{file.ordinal} · {file.filename} ·
        {file.frames === null ? " 利用不可" : ` ${file.frames} フレーム`}</li>)}</ul>
    </section> : null}
    {page?.connections.length ? <section className="panel">
      <h2>TCP 接続</h2>
      <div className="table-wrap"><table>
        <thead><tr><th>ストリーム</th><th>送信元</th><th>宛先</th><th>フレーム</th><th>再送兆候</th><th>FIN / RST</th><th>TLS / ALPN</th><th>RTT 推定</th></tr></thead>
        <tbody>{page.connections.map((row) => <tr key={row.stream}>
          <td><button className="text-button" onClick={() => selectConnection(row.stream)}>{row.stream}</button></td>
          <td className="mono">{row.client}:{row.client_port}</td><td className="mono">{row.server}:{row.server_port}</td><td>{row.frames}</td><td>{row.retransmissions}</td>
          <td>{row.fin_count} / {row.reset_count}</td><td>{row.tls_version ?? "—"} / {row.alpn ?? "—"}</td>
          <td>{row.rtt_us == null ? "—" : `${(row.rtt_us / 1000).toFixed(2)} ms`}</td>
        </tr>)}</tbody>
      </table></div>
      <div className="actions">
        <button disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - 100))}>前の接続</button>
        <button disabled={offset + 100 >= (page.total_connections ?? 0)} onClick={() => setOffset(offset + 100)}>次の接続</button>
      </div>
    </section> : null}
    {connection !== undefined && <section className="panel">
      <div className="section-heading"><h2>TCP ストリーム {connection}</h2>
        <div className="actions">
          <button onClick={() => void copyFilter(`tcp.stream == ${connection}`)}>統合キャプチャ用フィルタをコピー</button>
          {canExtract && <button disabled={busy} onClick={() => void extract("stream")}>ストリームを抽出</button>}
        </div>
      </div>
      {selectedConnection && <dl className="metrics">
        <div><dt>TTL / Window</dt><dd>{selectedConnection.ttl ?? "—"} / {selectedConnection.tcp_window ?? "—"}</dd></div>
        <div><dt>MSS / Window Scale</dt><dd>{selectedConnection.mss ?? "—"} / {selectedConnection.window_scale ?? "—"}</dd></div>
        <div><dt>TCP オプション</dt><dd>{[
          selectedConnection.sack_permitted === 1 ? "SACK" : "",
          selectedConnection.tcp_timestamps === 1 ? "Timestamp" : "",
        ].filter(Boolean).join(", ") || "—"}</dd></div>
        <div><dt>ALPN（提示）</dt><dd>{selectedConnection.alpn_offered ?? "—"}</dd></div>
        <div><dt>ALPN（選択）</dt><dd>{selectedConnection.alpn ?? "—"}</dd></div>
        <div><dt>JA3</dt><dd>{selectedConnection.ja3 ?? "—"}</dd></div>
        <div><dt>JA4</dt><dd>{selectedConnection.ja4 ?? "—"}</dd></div>
      </dl>}
      <div className="actions">{packetFrames.map((frame) => <button key={frame.number}
        onClick={() => void show(frame.file_id, frame.frame)}>{frame.file_id}:{frame.frame}</button>)}</div>
    </section>}
    {copy && <p className="muted"><code>{copy}</code></p>}
    {canExtract && <section className="panel">
      <h2>時間範囲の抽出</h2>
      <div className="actions">
        <label>開始（端末時刻）<input type="datetime-local" step="1" value={range.start}
          onChange={(event) => setRange({ ...range, start: event.target.value })} /></label>
        <label>終了（端末時刻）<input type="datetime-local" step="1" value={range.end}
          onChange={(event) => setRange({ ...range, end: event.target.value })} /></label>
        <button disabled={busy || !range.start || !range.end || range.start > range.end}
          onClick={() => void extract("range")}>時間範囲を抽出</button>
      </div>
    </section>}
  </main>;
}

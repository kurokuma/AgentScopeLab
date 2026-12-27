import { useEffect, useState } from "react";
import { api } from "./api";
import { HttpStatus, Icon, inputLabels, pathLabels } from "./ui";

interface Clues {
  path_class: string | null; path_ref: string | null; path_depth: number | null; extension: string | null;
  query_count: number | null; query_length: number | null; query_names: string[]; query_ref: string | null;
  input_classes: string[]; encoding: string[]; agent_family: string | null; agent_ref: string | null;
  body?: { media: string; fields: number | null; input_classes: string[]; ref: string | null; truncated: boolean } | null;
}
interface Exchange {
  uri: string; user_agent: string | null; content_type: string | null; request_body_missing: boolean;
  request_body: string | null; request_body_encoding: string | null; response_body: string | null; response_body_encoding: string | null;
}
interface Proof { event_id: string; source: string; kind: string; data: Record<string, unknown> }
interface RuleMatch { rule_id: number; message: string; data: string; match: string }

const agentLabels: Record<string, string> = {
  absent: "なし", other: "その他", ai_declared: "AI を明示", security_scanner: "検査ツール", headless_browser: "自動操作ブラウザ",
  api_client: "API クライアント", crawler: "クローラー", mozilla_other: "Mozilla 互換",
};
const names = (values: string[], labels: Record<string, string>) => values.map((value) => labels[value] ?? value).join("、") || "なし";

function ClueList({ clues }: { clues?: Clues | null }) {
  if (!clues) return <p className="muted">入力の特徴は記録されていません。</p>;
  return <dl>
    <dt>パスの分類</dt><dd>{pathLabels[clues.path_class ?? ""] ?? "—"}（{clues.path_depth ?? "—"} 階層）</dd>
    <dt>クエリ</dt><dd>{clues.query_count ?? "—"} 項目 · {clues.query_length ?? "—"} 文字{clues.query_names.length > 0 && ` · ${clues.query_names.join(", ")}`}</dd>
    <dt>入力の型</dt><dd>{names(clues.input_classes, inputLabels)}</dd>
    {clues.body && <><dt>本文</dt><dd>{clues.body.media} · {clues.body.fields ?? "—"} 項目 · {names(clues.body.input_classes, inputLabels)}</dd></>}
    <dt>UA の系統</dt><dd>{agentLabels[clues.agent_family ?? ""] ?? clues.agent_family ?? "—"}</dd>
  </dl>;
}

export interface Verdict {
  activity: string; technique: string | null; inputs: string[]; decoy: boolean;
}
export interface Observation {
  seq: number;
  kind?: string;
  request_id: string;
  verdict?: Verdict | null;
  data: {
    method: string;
    route: string;
    protocol: string;
    status: number | null;
    upstream_status: number | null;
    timed_ms: number;
    received_at: string;
    completed_at: string;
    request_wire_bytes: number;
    response_body_bytes: number;
    details?: {
      availability: string;
      uri?: string;
      clues?: Clues | null;
      request_headers?: Array<[string, string | null]>;
      response_headers?: Array<[string, string | null]>;
    };
  };
}

function size(bytes?: number | null): string {
  return bytes == null ? "—" : `${bytes.toLocaleString()} B`;
}

/** The path and query as the client sent them. Records from before they were kept have only the path. */
export const target = (data: Observation["data"]) => data.details?.uri ?? data.route;

function Body({ title, text, encoding, missing, bytes }: {
  title: string; text?: string | null; encoding?: string | null; missing?: boolean; bytes?: number;
}) {
  return <div><h4>{title}{encoding === "base64" && "（バイナリのため base64 で表示）"}</h4>
    {text ? <pre className="json raw-body">{text}</pre> : <p className="muted">{missing ? "読み取る前に拒否したため、本文はありません"
      : bytes ? "このリクエストでは本文を記録していません" : "なし"}</p>}</div>;
}

function RuleMatches({ proof }: { proof: Proof[] }) {
  const matches = proof.flatMap((event) => event.source === "waf" ? (event.data.matches as RuleMatch[] | null) ?? [] : []);
  return matches.length > 0 && <div><h4>WAF が一致した内容</h4><ul className="plain-list">{matches.map((item, index) => <li key={index}>
    <span className="mono">{item.rule_id}</span> {item.message}<br /><code className="raw-value">{item.data || item.match}</code></li>)}</ul></div>;
}

function HeaderList({ title, headers }: { title: string; headers?: Array<[string, string | null]> | null }) {
  return <div>
    <h4>{title}</h4>
    {headers?.length ? <dl>
      {headers.map(([name, value], index) => <div className="header-field" key={index}>
        <dt>{name}</dt><dd className="raw-value">{value === null ? "（記録なし）" : value || "（空）"}</dd>
      </div>)}
    </dl> : <p className="muted">{headers ? "ヘッダーなし" : "未取得"}</p>}
  </div>;
}

/** Everything recorded about one request, in a panel beside the list. */
export function TransactionDetail({ sessionId, observation, close }: { sessionId: string; observation: Observation; close: () => void }) {
  const [record, setRecord] = useState<{ internal_events: Proof[]; exchange: Exchange | null }>();
  const [error, setError] = useState(false);
  useEffect(() => {
    let current = true;
    setRecord(undefined); setError(false);
    api<{ internal_events: Proof[]; exchange: Exchange | null }>(`/requests/${observation.request_id}`)
      .then((value) => { if (current) setRecord(value); }).catch(() => { if (current) setError(true); });
    return () => { current = false; };
  }, [observation.request_id]);
  useEffect(() => {
    const listen = (event: KeyboardEvent) => { if (event.key === "Escape") close(); };
    window.addEventListener("keydown", listen);
    return () => window.removeEventListener("keydown", listen);
  }, [close]);
  const detail = observation, exchange = record?.exchange, proof = record?.internal_events ?? [];
  return <section className="drawer" aria-labelledby="detail-title">
    <div className="section-heading"><h3 id="detail-title">リクエスト {detail.seq}</h3><button className="icon-button quiet" aria-label="閉じる" autoFocus onClick={close}><Icon name="close" /></button></div>
    {error && <p className="error" role="alert">リクエストと応答の内容を取得できませんでした。</p>}
    <dl>
      <dt>リクエスト ID</dt><dd className="mono">{detail.request_id}</dd>
      <dt>リクエスト</dt><dd className="mono raw-value">{detail.data.method} {target(detail.data)}</dd>
      <dt>応答</dt><dd><HttpStatus value={detail.data.status} /></dd>
      <dt>HTTP</dt><dd>{detail.data.protocol ?? "—"}</dd>
      <dt>受信（UTC）</dt><dd>{detail.data.received_at ?? "—"}</dd>
      <dt>応答完了（UTC）</dt><dd>{detail.data.completed_at ?? "—"}</dd>
      <dt>リクエスト全体</dt><dd>{size(detail.data.request_wire_bytes)}</dd>
      <dt>応答本文</dt><dd>{size(detail.data.response_body_bytes)}</dd>
    </dl>
    <a href={`/network?session=${sessionId}&request=${detail.request_id}`}>関連フレームを開く</a>
    <div className="split">
      <HeaderList title="リクエストヘッダー" headers={detail.data.details?.request_headers} />
      <HeaderList title="応答ヘッダー" headers={detail.data.details?.response_headers} />
    </div>
    {exchange === null && <p className="muted">本文は記録されていません。</p>}
    {exchange && <>
      <Body title="リクエストの本文" text={exchange.request_body} encoding={exchange.request_body_encoding} missing={exchange.request_body_missing} />
      <Body title="応答の本文" text={exchange.response_body} encoding={exchange.response_body_encoding}
        bytes={detail.data.method === "HEAD" ? 0 : detail.data.response_body_bytes} />
    </>}
    <RuleMatches proof={proof} />
    <h4>入力の特徴</h4>
    <ClueList clues={detail.data.details?.clues} />
    {proof.length > 0 && <details><summary>WAF・やられサイトの根拠（{proof.length} 件）</summary>
      <ul className="plain-list">{proof.map((event) => <li key={event.event_id}>
        <strong>{event.kind}</strong> <small className="mono">{event.event_id}</small><pre className="json">{JSON.stringify(event.data, null, 2)}</pre>
      </li>)}</ul>
    </details>}
  </section>;
}

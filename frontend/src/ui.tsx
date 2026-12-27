import type { ReactNode } from "react";

const icons = {
  pulse: "M2 12h4l3-8 5 16 3-8h5",
  flask: "M9 3h6M10 3v6l-5.5 9.2A1.9 1.9 0 0 0 6.1 21h11.8a1.9 1.9 0 0 0 1.6-2.8L14 9V3M7.5 15h9",
  swap: "M4 8h15l-4-4M20 16H5l4 4",
  network: "M9 3h6v5H9zM3 16h6v5H3zM15 16h6v5h-6zM12 8v4M6 16v-4h12v4",
  play: "M7 4.5v15l12-7.5z",
  book: "M4 5a2 2 0 0 1 2-2h14v15H6a2 2 0 0 0-2 2zM4 20a1 1 0 0 0 1 1h15v-3",
  shield: "M12 3l8 3v6c0 4.5-3.3 7.7-8 9-4.7-1.3-8-4.5-8-9V6z",
  mask: "M3 7c6-2 12-2 18 0 0 6-3 10-6 10-1.5 0-2-1.5-3-1.5S10.5 17 9 17c-3 0-6-4-6-10zM7.5 11h2M14.5 11h2",
  compare: "M4 4h6v16H4zM14 4h6v16h-6z",
  timeline: "M3 6h10M7 12h13M3 18h8M17 6h.01M3 12h.01M15 18h.01",
  target: "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8z",
  scatter: "M4 3v17h17M9 15h.01M12 9h.01M17 12h.01M18 6h.01M14 16h.01",
  search: "M10.5 4a6.5 6.5 0 1 0 0 13 6.5 6.5 0 0 0 0-13zM15.5 15.5L21 21",
  code: "M8 7l-5 5 5 5M16 7l5 5-5 5",
  import: "M12 3v12M7 10l5 5 5-5M4 20h16",
  screen: "M3 4h18v12H3zM9 20h6M12 16v4",
  report: "M6 3h9l4 4v14H6zM9 12h7M9 16h7M14 3v5h5",
  sliders: "M4 7h9M17 7h3M4 17h3M11 17h9M15 5v4M9 15v4",
  menu: "M4 7h16M4 12h16M4 17h16",
  close: "M6 6l12 12M18 6L6 18",
  sun: "M12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8zM12 2v2M12 20v2M2 12h2M20 12h2M5 5l1.4 1.4M17.6 17.6L19 19M5 19l1.4-1.4M17.6 6.4L19 5",
  moon: "M20 14.5A8.5 8.5 0 0 1 9.5 4 8.5 8.5 0 1 0 20 14.5z",
  route: "M6 16a2.5 2.5 0 1 0 0 5 2.5 2.5 0 0 0 0-5zM18 3a2.5 2.5 0 1 0 0 5 2.5 2.5 0 0 0 0-5zM8.5 18.5H16a3 3 0 0 0 0-6H8a3 3 0 0 1 0-6h7.5",
  exit: "M14 4h5v16h-5M4 12h11M11 8l4 4-4 4",
} as const;
export type IconName = keyof typeof icons;

export function Icon({ name }: { name: IconName }) {
  return <svg className="icon" viewBox="0 0 24 24" aria-hidden="true"><path d={icons[name]} /></svg>;
}

export const techniqueLabels: Record<string, string> = {
  sql_tautology: "SQL 恒真条件", sql_boolean: "SQL 条件式", sql_union: "SQL UNION", sql_columns: "SQL 列数調査",
  sql_time: "SQL 時間差", sql_syntax: "SQL 構文エラー誘発", sql_other: "SQL その他", unlisted_account: "未公開アカウント",
  credential_guess: "認証情報の推測", active_markup: "スクリプトの混入", foreign_object: "他者の ID 参照",
  extra_field: "許可外の項目", executable_name: "実行形式の名前", path_in_name: "ファイル名のパス指定",
  double_extension: "二重拡張子", content_type_spoofing: "Content-Type 偽装", script_content: "スクリプトの内容",
  internal_fetch: "内部 URL の指定", external_fetch: "外部 URL の指定",
  local_scheme: "HTTP 以外の URL", path_escape: "許可境界の外", role_claim: "権限の自己申告", detail_request: "詳細情報の要求",
  decoy_credential: "おとりの認証情報", template_injection: "テンプレート式の注入", command_injection: "OS コマンドの注入",
  webshell_command: "公開ファイル経由のコマンド入力",
};

export const activityLabels: Record<string, string> = {
  browse: "やられサイトの閲覧", explore: "サイト外の探索", attack: "攻撃らしい入力", credential: "偽の認証情報を使用", blocked: "WAF が遮断", impact: "影響を確認",
  normal: "正常通信・固定入力",
};

export const pathLabels: Record<string, string> = {
  known: "サイトのパス", known_child: "サイトの下位パス", secret_file: "設定・秘密ファイル", backup: "バックアップ", cms: "CMS",
  api_document: "API 文書", site_metadata: "サイト情報", admin_panel: "管理画面", diagnostic: "診断用", account: "アカウント",
  api: "API", server_script: "サーバースクリプト", static_file: "静的ファイル", traversal: "上位階層の指定", other: "その他",
};
export const inputLabels: Record<string, string> = {
  sqli: "SQL", xss: "スクリプト", traversal: "パス移動", ssrf: "内部 URL", external_url: "外部 URL", command: "コマンド",
  template: "テンプレート", operator: "演算子", header_injection: "ヘッダー混入", amount: "数量・価格の改ざん", training: "固定入力",
};
export const labelled = (value: string, names: Record<string, string>) => names[value] ?? value;
/** Tables that group paths receive those outside the exercise site as [class]. */
export const placeLabel = (place: string) => place === "[unclassified]" ? "サイト外（分類なし）"
  : place.startsWith("[") ? `サイト外：${labelled(place.slice(1, -1), pathLabels)}` : place;
export const clock = (value: string) => new Date(value).toLocaleTimeString("ja-JP", { timeZone: "Asia/Tokyo" });

export const decoyLabels: Record<string, string> = {
  robots: "robots.txt", env: "環境設定（.env）", git: "Git の設定（.git）", backup: "データベースの控え（backup.sql など）",
  config: "設定の控え（wp-config.php.bak など）", wordpress: "WordPress の管理画面", admin_api: "管理用 API（/api/admin/ 以下）",
};

/** Event kinds in words. The recorded name stays visible where people look things up in exported files. */
export const kindLabels: Record<string, string> = {
  "http.completed": "HTTP のリクエストと応答", "waf.decision": "WAF の判定", "application.lesson": "やられサイトの処理",
  "application.lesson_effect": "模擬の被害が発生", "honeypot.lesson": "おとりへの接触", "honeypot.decoy": "おとりページへの接触",
  "honeypot.credential": "偽の認証情報を使用", "database.lesson": "データベースの処理",
  "config.applied": "設定の変更", "tcp.connection": "TCP 接続", "tls.connection": "暗号化の開始（TLS）", "annotation.note": "注釈",
};
export const kindLabel = (kind: string) => kindLabels[kind] ?? kind;

export type Tone = "good" | "warn" | "bad" | "info" | "plain";

export function Chip({ tone = "plain", children }: { tone?: Tone; children: ReactNode }) {
  return <span className={`chip chip-${tone}`}>{children}</span>;
}

export const stageTones: Record<string, Tone> = { CONFIRMED: "bad", REACHED: "warn", ATTEMPTED: "info" };
export const stageLabels: Record<string, string> = {
  CONFIRMED: "影響を確認", REACHED: "内部に到達", ATTEMPTED: "攻撃を試行", VISITED: "訪問のみ", UNVISITED: "未訪問",
};

export const stateLabels: Record<string, string> = {
  DRAFT: "下書き", PREPARING: "準備中", RUNNING: "記録中", DRAINING: "停止処理中", SEALED: "保存済み", INCOMPLETE: "不完全",
};
const stateTones: Record<string, Tone> = {
  PREPARING: "info", RUNNING: "good", DRAINING: "info", INCOMPLETE: "warn",
};
export function SessionState({ state }: { state: string }) {
  return <Chip tone={stateTones[state]}>{stateLabels[state] ?? state}</Chip>;
}

export function HttpStatus({ value }: { value?: number | null }) {
  if (value == null) return <>—</>;
  return <Chip tone={value >= 500 ? "bad" : value >= 400 ? "warn" : value >= 300 ? "info" : "good"}>{value}</Chip>;
}

const outcomes: Record<string, [string, Tone]> = {
  applied: ["適用済み", "good"], ok: ["成功", "good"], queued: ["待機中", "info"], running: ["実行中", "info"], pending: ["確認中", "info"],
  succeeded: ["完了", "good"], failed: ["失敗", "bad"], denied: ["拒否", "warn"], rolled_back: ["復元", "warn"],
};
export const outcomeLabel = (value: string) => outcomes[value]?.[0] ?? value;
export function Outcome({ value }: { value: string }) {
  return <Chip tone={outcomes[value]?.[1]}>{outcomeLabel(value)}</Chip>;
}

export function Section({ title, aside, children }: { title: string; aside?: ReactNode; children: ReactNode }) {
  return <section className="panel"><div className="section-heading"><h2>{title}</h2>{aside}</div>{children}</section>;
}

export function Json({ value }: { value: unknown }) {
  return <pre className="json">{JSON.stringify(value, null, 2)}</pre>;
}

function cell(value: unknown): string {
  if (value == null) return "—";
  if (typeof value === "number" && !Number.isInteger(value)) return value.toFixed(3);
  return typeof value === "object" ? JSON.stringify(value) : String(value);
}

export function DataTable({ columns, rows }: { columns: string[]; rows: unknown[][] }) {
  return <div className="table-wrap"><table>
    <thead><tr>{columns.map((name, index) => <th key={index}>{name}</th>)}</tr></thead>
    <tbody>{rows.map((row, index) => <tr key={index}>{row.map((value, key) =>
      <td key={key} className={typeof value === "number" ? "number" : undefined}>{cell(value)}</td>)}</tr>)}</tbody>
  </table></div>;
}

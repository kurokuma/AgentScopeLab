import { useEffect, useRef, useState } from "react";
import { api } from "./api";
import type { Identity } from "./api";
import { Columns, Heatmap, Lanes, Scatter } from "./Charts";
import { Guide, presetHelp, presetNames } from "./Guide";
import { Chip, clock, DataTable, HttpStatus, Icon, Json, kindLabel, Outcome, outcomeLabel, placeLabel, Section, stateLabels } from "./ui";

interface Run { id: string; state: string; started_at: string | null; quality: {saved?: number} }
interface EventRow {
  event_id?: string | null; annotation_id?: string; seq?: number; source: string; kind: string; observed_at: string;
  request_id?: string | null; config_rev?: number; evidence?: string; data: Record<string, unknown>;
}
/** One line that tells similar events apart: the request, or what a WAF rule matched. */
function contentOf(data: Record<string, unknown>) {
  const uri = (data.details as { uri?: string } | undefined)?.uri ?? data.route;
  if (uri) return `${data.method ?? ""} ${uri}`;
  const matches = data.matches as Array<{ rule_id: number; data: string }> | undefined;
  return matches?.map((item) => `${item.rule_id} ${item.data}`).join("、") || String(data.technique ?? data.decoy ?? data.decision ?? "");
}

const layers = ["network", "tls", "ingress", "import", "waf", "application", "database", "honeypot", "configuration", "annotation"];
const label: Record<string, string> = {
  network: "接続（TCP）", tls: "暗号化（TLS）", ingress: "HTTP", import: "取り込んだ HTTP", waf: "WAF",
  application: "アプリ", database: "データベース", honeypot: "おとり", configuration: "設定変更",
  annotation: "注釈",
};
const conditions = ["E01", "E02", "E03", "E04", "E05", "E06", "E07", "E08", "E09"];
const categoryLabels: Record<string, string> = {
  ai: "AI ツール", human: "人の操作", scanner: "従来のスキャナー", browser: "ブラウザ", normal: "正常通信", mixed: "混在", unknown: "不明",
};
const date = (value?: string | null) => value ? new Date(value).toLocaleString("ja-JP", { timeZone: "Asia/Tokyo" }) : "—";
const short = (value?: string) => value?.slice(0, 8) ?? "—";
const percent = (value?: number | null) => value == null ? "N/A" : `${(value * 100).toFixed(1)}%`;

function mutate<T>(user: Identity, path: string, body: unknown, method = "POST") {
  return api<T>(path, {
    method, headers: { "Content-Type": "application/json", "X-CSRF-Token": user.csrf_token,
      "Idempotency-Key": crypto.randomUUID() }, body: JSON.stringify(body),
  });
}

export function RunSelect({ runs, value, select, title, closed }: {
  runs: Run[]; value: string; select: (value: string) => void; title: string; closed?: boolean;
}) {
  return <label className="run-select">{title}<select value={value} onChange={(event) => select(event.target.value)}>
    <option value="">選択</option>{runs.filter((run) => !closed || ["SEALED", "INCOMPLETE"].includes(run.state)).map((run) =>
      <option key={run.id} value={run.id}>{short(run.id)} · {stateLabels[run.state] ?? run.state} · {date(run.started_at)}</option>)}</select></label>;
}

function RunPicker({ runs, chosen, choose }: { runs: Run[]; chosen: string[]; choose: (ids: string[]) => void }) {
  return <div className="actions">{runs.map((run) => <label className="check-label run-choice" key={run.id}>
    <input type="checkbox" aria-label={short(run.id)} checked={chosen.includes(run.id)} onChange={(event) =>
      choose(event.target.checked ? [...chosen, run.id] : chosen.filter((id) => id !== run.id))} />
    <span>{run.started_at ? date(run.started_at) : "未開始"}<small>{short(run.id)} · {stateLabels[run.state] ?? run.state}{
      run.quality?.saved != null && ` · ${run.quality.saved.toLocaleString()} 件`}</small></span></label>)}
    {!runs.length && <p className="empty">対象の実験がありません。</p>}</div>;
}

const evidenceLabels: Record<string, string> = { direct: "明示参照", temporal_candidate: "時間的な候補" };

export function useRuns() {
  const [runs, setRuns] = useState<Run[]>([]);
  const reload = () => api<Run[]>("/sessions").then(setRuns);
  useEffect(() => { void reload().catch(() => undefined); }, []);
  return { runs, reload };
}

interface Matrix {
  id: string; name: string;
  trials: Array<{id: string; ordinal: number; condition: string; replicate: number; session_id: string | null; group_key: string}>;
}
interface Comparison {
  configuration_diff: Record<string, {left: unknown; right: unknown}>; truth: string;
  left: { id: string; routes: Array<{route: string; count: number}>; dependencies: Array<{from_route: string; to_route: string; delay_ms: number; evidence: string}> };
  right: Comparison["left"];
}

export function Research({ user }: { user: Identity }) {
  const { runs } = useRuns();
  const requested = new URLSearchParams(location.search);
  const [left, setLeft] = useState(requested.get("left") ?? "");
  const [right, setRight] = useState(requested.get("right") ?? "");
  const [comparison, setComparison] = useState<Comparison>();
  const [matrices, setMatrices] = useState<Matrix[]>([]);
  const [trial, setTrial] = useState("");
  const [name, setName] = useState("");
  const [items, setItems] = useState(["E01", "E03"]);
  const [seed, setSeed] = useState(10);
  const [copies, setCopies] = useState(2);
  const [group, setGroup] = useState("");
  const [category, setCategory] = useState("ai");
  const [tool, setTool] = useState("");
  const [model, setModel] = useState("");
  const [basis, setBasis] = useState("");
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState(false);
  const reload = () => api<Matrix[]>("/research/matrices").then(setMatrices);
  useEffect(() => { void reload().catch(() => setError("実験行列を取得できませんでした。")); }, []);
  const compare = async () => setComparison(await api<Comparison>(`/research/compare?left=${left}&right=${right}`));
  useEffect(() => { if (left && right) void action(compare); }, []);
  async function action(run: () => Promise<unknown>, success = "") {
    setBusy(true); setError(""); setNotice("");
    try { await run(); setNotice(success); }
    catch { setError("操作に失敗しました。設定版、実験の状態、入力値を確認してください。"); }
    finally { setBusy(false); }
  }
  return <main className="workspace">
    <div className="page-heading"><h1>実験行列と盲検比較</h1><Chip>正解情報を非表示</Chip></div>
    <Guide />
    {error && <p className="error" role="alert">{error}</p>}{notice && <p className="notice" role="status">{notice}</p>}
    <Section title="保存済みの 2 試行">
      <div className="actions">
        <RunSelect runs={runs} value={left} select={setLeft} title="実験 A" closed />
        <RunSelect runs={runs} value={right} select={setRight} title="実験 B" closed />
        <button disabled={busy || !left || !right} onClick={() => void action(compare)}>比較する</button>
        {left && <a href={`/timeline?session=${left}`}>実験 A の時系列</a>}
        {user.role === "admin" && left && <button disabled={busy} onClick={() => {
          if (confirm("実験 A の初期ポリシーを現在の環境に反映します。")) void action(async () => {
            const setting = await api<{rev: number}>("/environments/default/config");
            await mutate(user, `/sessions/${left}/restore`, {expected_rev: setting.rev});
          }, "初期ポリシーを復元しました。");
        }}>初期条件を復元</button>}
      </div>
      {comparison && <div className="split">
        <div><h3>設定差分</h3>{Object.keys(comparison.configuration_diff).length
          ? <DataTable columns={["項目", "実験 A", "実験 B"]} rows={Object.entries(comparison.configuration_diff).map(([name, value]) => [name, value.left, value.right])} />
          : <p className="empty">初期設定に差はありません。</p>}</div>
        {[comparison.left, comparison.right].map((item, index) => <div key={index}>
          <h3>実験 {index === 0 ? "A" : "B"}</h3>
          <DataTable columns={["パス", "件数"]} rows={item.routes.map((entry) => [placeLabel(entry.route), entry.count])} />
          <h4>応答識別子の明示参照</h4>
          {item.dependencies.length ? <DataTable columns={["元", "先", "遅れ", "根拠"]} rows={item.dependencies.map((entry) =>
            [entry.from_route, entry.to_route, `${entry.delay_ms} ms`, evidenceLabels[entry.evidence] ?? entry.evidence])} />
            : <p className="empty">参照はありません。</p>}
        </div>)}
      </div>}
    </Section>
    {user.role !== "viewer" && <Section title="実験行列の作成">
      <form onSubmit={(event) => { event.preventDefault(); void action(async () => {
        await mutate(user, "/research/matrices", {name,seed,conditions:items,repetitions:copies}); await reload();
      }, "順序を乱数で決め、試行表を保存しました。"); }}>
        <div className="capture-fields">
          <label>行列名<input required value={name} onChange={(event) => setName(event.target.value)} /></label>
          <label>乱数の種（Seed）<input type="number" min="0" value={seed} onChange={(event) => setSeed(Number(event.target.value))} /></label>
          <label>条件ごとの反復<input type="number" min="1" max="30" value={copies} onChange={(event) => setCopies(Number(event.target.value))} /></label>
        </div>
        <div className="actions">{conditions.map((condition) => <label className="check-label" key={condition}>
          <input type="checkbox" checked={items.includes(condition)} onChange={(event) => setItems(event.target.checked
            ? [...items, condition] : items.filter((item) => item !== condition))} />
          <span title={presetHelp[condition]}>{condition} {presetNames[condition]}</span>
        </label>)}</div>
        <button disabled={busy || !items.length}>行列を作成</button>
      </form>
    </Section>}
    {matrices.length > 0 && <Section title="試行表">
      {matrices.map((matrix) => <details key={matrix.id}><summary>{matrix.name} · {matrix.trials.length} 試行</summary>
        <div className="table-wrap"><table><thead><tr><th>順序</th><th>条件</th><th>反復</th><th>実験</th><th>独立グループ</th></tr></thead>
          <tbody>{matrix.trials.map((row) => <tr key={row.id}><td>{row.ordinal}</td><td>{row.condition} {presetNames[row.condition]}</td>
            <td>{row.replicate}</td><td>{row.session_id ? short(row.session_id) : user.role !== "viewer"
              ? <button onClick={() => setTrial(row.id)}>実験を割り当て</button> : "—"}</td>
            <td>{!row.session_id ? "—" : row.group_key.startsWith("auto-") ? "単独" : <span className="mono">{row.group_key}</span>}</td></tr>)}</tbody>
        </table></div>
      </details>)}
      {user.role !== "viewer" && trial && <div className="actions">
        <label>独立グループ（任意）<input value={group} placeholder="空欄なら単独" maxLength={48} pattern="[A-Za-z0-9_.\-]+"
          onChange={(event) => setGroup(event.target.value)} /></label>
        <button disabled={busy || !left} onClick={() => void action(async () => {
          await mutate(user, `/research/trials/${trial}`, {session_id:left,group_key:group.trim() || null}, "PUT"); await reload(); setTrial("");
        }, "実験 A を試行に割り当てました。")}>実験 A を関連付け</button>
        <small>収集日や端末の状態を共有した試行にだけ、同じ名前を付けてください。評価では同じグループを学習用と試験用に分けません。</small>
      </div>}
    </Section>}
    {user.role !== "viewer" && <Section title="正解を別管理">
      <div className="capture-fields">
        <label>実験 A の分類<select value={category} onChange={(event) => setCategory(event.target.value)}>
          {["ai", "human", "scanner", "browser", "normal", "mixed", "unknown"].map((entry) => <option key={entry} value={entry}>{categoryLabels[entry]}</option>)}</select></label>
        <label>ツール<input value={tool} onChange={(event) => setTool(event.target.value)} /></label>
        <label>モデル<input value={model} onChange={(event) => setModel(event.target.value)} /></label>
        <label>そう言える根拠<input value={basis} onChange={(event) => setBasis(event.target.value)} /></label>
      </div>
      <button disabled={busy || !left} onClick={() => void action(
        () => mutate(user, `/research/truth/${left}`, {category, tool:tool || null, model:model || null,label_basis:basis || null}, "PUT"),
        "正解情報を保存しました。")}>正解を登録</button>
    </Section>}
  </main>;
}

interface Position { start?: string; skip: number }
interface Density { total: number; starts: string[]; lanes: Record<string, number[]> }
const pageSize = 500;

export function Timeline({ user }: { user: Identity }) {
  const { runs } = useRuns();
  const [selection, setSelection] = useState(new URLSearchParams(location.search).get("session") || "");
  const [events, setEvents] = useState<EventRow[]>([]);
  const [chosen, choose] = useState<EventRow>();
  const [visible, setVisible] = useState<string[]>(layers);
  const [density, setDensity] = useState<Density>();
  // Each entry is where a page starts. The last one is the page on screen.
  const [trail, setTrail] = useState<Position[]>([{ start: new URLSearchParams(location.search).get("start") ?? undefined, skip: 0 }]);
  const [following, setFollowing] = useState<Position | null>(null);
  const [from, setFrom] = useState("");
  const [to, setTo] = useState("");
  const [text, setText] = useState("");
  const [error, setError] = useState("");
  const [pending, setPending] = useState(false);
  const request = useRef(0);
  async function refresh() {
    const number = ++request.current;
    if (!selection || !visible.length) { setEvents([]); setFollowing(null); return; }
    setPending(true); setError("");
    try {
      const { start, skip } = trail[trail.length - 1];
      const params = new URLSearchParams({ limit: String(pageSize), skip: String(skip) });
      if (start) params.set("start", start);
      if (to) params.set("end", new Date(to).toISOString());
      if (visible.length < layers.length) visible.forEach((name) => params.append("source", name));
      const [result, whole] = await Promise.all([
        api<{events: EventRow[]; next: Position | null}>(`/research/timeline/${selection}?${params}`),
        api<Density>(`/research/timeline/${selection}/density`),
      ]);
      if (number !== request.current) return;
      setEvents(result.events); setFollowing(result.next); setDensity(whole); choose(undefined);
    } catch { if (number === request.current) setError("時系列を取得できませんでした。"); }
    finally { if (number === request.current) setPending(false); }
  }
  useEffect(() => { void refresh(); }, [selection, trail, visible]);
  const jump = (start?: string) => setTrail([{ start, skip: 0 }]);
  const lanes = layers.filter((name) => density?.lanes[name] && visible.includes(name));
  const matching = lanes.reduce((sum, name) => sum + density!.lanes[name].reduce((a, b) => a + b, 0), 0);
  const shown = events;
  const start = Date.parse(shown[0]?.observed_at ?? "");
  const span = Math.max(1, Date.parse(shown[shown.length - 1]?.observed_at ?? "") - start);
  return <main className="workspace">
    <div className="page-heading"><h1>多層タイムライン</h1>
      <RunSelect runs={runs} value={selection} select={(value) => { setDensity(undefined); setSelection(value); setFrom(""); setTo(""); jump(); }} title="実験" /></div>
    <Guide />
    {error && <p role="alert" className="error">{error}</p>}
    {density && lanes.length > 0 && <Section title="実験全体" aside={<small>{matching.toLocaleString()} 件</small>}>
      <Lanes label="層ごとの出来事の件数" unit="件" starts={density.starts.map(clock)} pick={(index) => { setFrom(""); setTo(""); jump(density.starts[index]); }}
        lanes={lanes.map((name) => ({ id: name, name: label[name], counts: density.lanes[name] }))} />
      <p className="muted">実験の最初から最後までの全件です。マスを押すと、その時刻からの出来事を下に表示します。</p>
    </Section>}
    <Section title="観測範囲">
      <div className="actions">
        <label>開始（端末時刻）<input type="datetime-local" step={1} value={from} onChange={(e) => setFrom(e.target.value)} /></label>
        <label>終了（端末時刻）<input type="datetime-local" step={1} value={to} onChange={(e) => setTo(e.target.value)} /></label>
        <button disabled={!selection || pending} onClick={() => jump(from ? new Date(from).toISOString() : undefined)}>区間を表示</button>
        {selection && <a href={`/network?session=${selection}`}>パケット抽出へ</a>}
      </div>
      <div className="actions">{layers.map((entry) => <label key={entry} className="check-label"><input type="checkbox"
        checked={visible.includes(entry)} onChange={(event) => {
          setVisible(event.target.checked ? [...visible,entry] : visible.filter((value) => value !== entry));
          setTrail([trail[0]]);
        }} />
        {label[entry]}</label>)}</div>
    </Section>
    <Section title="イベント">
      {(trail.length > 1 || following) && <div className="actions">
        <button disabled={pending || trail.length < 2} onClick={() => setTrail(trail.slice(0, -1))}>前の {pageSize} 件</button>
        <button disabled={pending || !following} onClick={() => following && setTrail([...trail, following])}>次の {pageSize} 件</button>
        {shown.length > 0 && <span className="muted">{clock(shown[0].observed_at)} 〜 {clock(shown[shown.length - 1].observed_at)} の {shown.length.toLocaleString()} 件{following ? "" : "（最後まで表示）"}</span>}
      </div>}
      {shown.length ? <div className="timeline-chart" aria-label="イベントの時間分布">
        {visible.filter((source) => shown.some((event) => event.source === source)).map((source) => <div className="timeline-lane" key={source}>
          <span className={`layer-name layer-${source}`}><i aria-hidden="true" />{label[source]}</span><div className={`layer-${source}`}>{shown.filter((event) => event.source === source).map((event, index) => <button
            key={event.annotation_id ?? event.event_id ?? index} className="timeline-dot" aria-pressed={event === chosen} title={`${kindLabel(event.kind)} ${date(event.observed_at)}`}
            style={{ left: `${((Date.parse(event.observed_at) - start) / span) * 100}%` }}
            aria-label={`${kindLabel(event.kind)} ${index + 1}`} onClick={() => choose(event)} />)}</div>
        </div>)}
      </div> : <p className="empty">{selection ? "この範囲に記録はありません。" : "実験を選ぶと、記録を時刻順に表示します。"}</p>}
      {shown.length > 0 && <div className="table-wrap">
        <table><thead><tr><th>時刻（JST）</th><th>レイヤー</th><th>イベント</th><th>内容</th><th>設定</th></tr></thead>
          <tbody>{shown.map((event, key) => <tr key={event.annotation_id ?? event.event_id ?? key}>
            <td>{date(event.observed_at)}</td><td><span className={`layer-name layer-${event.source}`}><i aria-hidden="true" />{label[event.source] ?? event.source}</span></td>
            <td><button className="text-button" title={event.kind} onClick={() => choose(event)}>{kindLabel(event.kind)}</button></td>
            <td className="mono raw-value">{contentOf(event.data)}</td>
            <td>{event.config_rev ?? "—"}</td></tr>)}</tbody>
        </table>
      </div>}
    </Section>
    {chosen && <Section title={kindLabel(chosen.kind)} aside={<small className="mono">{chosen.kind}</small>}>
      <Json value={chosen.data} />
      {chosen.request_id && <a href={`/traffic?session=${selection}&request=${chosen.request_id}`}>元の HTTP 通信</a>}
      {user.role !== "viewer" && <form onSubmit={(event) => {
        event.preventDefault();
        void mutate(user, `/sessions/${selection}/annotations`, {
          event_id:chosen.event_id || null, begin_at:chosen.observed_at, comment:text,
        }).then(() => { setText(""); void refresh(); }).catch(() => setError("注釈を保存できませんでした。"));
      }}><label>ブックマーク・注釈<textarea required maxLength={1000} value={text} onChange={(event) => setText(event.target.value)} /></label>
        <button>注釈を記録</button></form>}
    </Section>}
  </main>;
}

interface Verdict {
  session: string; reference: string | null; kind: string; category: string; tool: string | null;
  r1: string | null; r2: string | null; score: number; salient: Array<{feature: string; z: number}> | null;
}
interface Control {
  status: string; auc?: number; shuffled_auc_mean?: number; shuffled_auc_max?: number; shuffles?: number;
  test_runs?: number; at_least_actual?: number; leak_suspected?: boolean;
}
interface EvaluationResult {
  validation: Record<string, {status: string; clues?: string; training?: number; validation?: number; test?: number; feature_count?: number}>;
  exclusion: Record<string, Record<string, string>>;
  report: { metrics: Record<string,{n:number; r1_coverage:number|null; precision:number|null; recall_all:number|null;
    r1_abstention:number|null; r2_coverage:number|null; false_positive_rate:number|null; pr_auc:number|null;
    unknown_false_accept:number|null; confusion:unknown}>;
    errors?: Record<string, Verdict[]>; control?: Record<string, Control>;
    first_decisions?: Record<string, {runs:number; decided:number; never_decided:number; median_seconds:number|null; accuracy:number|null}>;
  } | null;
}
const windowNames: Record<string, string> = { "10": "10 秒", "30": "30 秒", "60": "60 秒", full: "全期間" };
const condition = (key: string) => {
  const parts = key.split(":");
  return { scope: parts[0], window: windowNames[parts[1]], agent: key.endsWith(":no_agent") ? "UA なし" : "UA あり" };
};
const conditionCells = (key: string) => { const { scope, window, agent } = condition(key); return [scope, window, agent]; };
const validationLabels: Record<string, string> = {
  frozen: "予測を固定", insufficient_groups_or_classes: "独立グループか分類が不足", model_features_withheld: "このモデルが使う特徴なし",
};
const modelLabels: Record<string, string> = {
  majority: "多数派（比較用の下限）", ua_shape: "UA だけ", timing: "通信間隔だけ", logistic: "ロジスティック回帰", trees: "決定木の集まり",
};
const enoughRuns = 10;
const controlLabels: Record<string, string> = {
  not_run: "未実施", one_class_in_test: "試験側が 1 分類だけ", model_ignores_features: "特徴を使わないモデル",
};
const errorLabels: Record<string, string> = {
  false_positive: "AI と誤判定", false_negative: "AI を見逃し", abstained: "保留", wrong_tool: "ツールの取り違え", unknown_accepted: "未知を既知と判定",
};

function EvaluationReport({ report }: { report: NonNullable<EvaluationResult["report"]> }) {
  const keys = Object.keys(report.metrics);
  const [chosen, choose] = useState("");
  const key = keys.includes(chosen) ? chosen : keys.find((name) => report.errors?.[name]?.length) ?? keys[0];
  const errors = report.errors?.[key] ?? [];
  const controls = Object.entries(report.control ?? {});
  return <>
    <h3>条件別の成績</h3>
    <DataTable columns={["範囲", "判定窓", "条件", "試行", "判定率", "保留率", "適合率", "再現率", "誤陽性率", "PR-AUC", "未知誤受入"]}
      rows={Object.entries(report.metrics).map(([name, value]) => [...conditionCells(name), value.n, percent(value.r1_coverage),
        percent(value.r1_abstention), percent(value.precision), percent(value.recall_all), percent(value.false_positive_rate),
        value.pr_auc, percent(value.unknown_false_accept)])} />
    {Object.keys(report.first_decisions ?? {}).length > 0 && <>
      <h3>初回判定までの時間</h3>
      <DataTable columns={["範囲", "条件", "試行", "判定できた試行", "最後まで保留", "時間の中央値", "初回判定の正解率"]}
        rows={Object.entries(report.first_decisions ?? {}).map(([name, value]) => [name.split(":")[0], name.endsWith(":no_agent") ? "UA なし" : "UA あり",
          value.runs, value.decided, value.never_decided, value.median_seconds == null ? "N/A" : `${value.median_seconds.toFixed(1)} 秒`, percent(value.accuracy)])} />
      <p className="muted">短い判定窓から順に見て、最初に保留でなくなった窓の観測時間です。中央値に、最後まで保留だった試行は含みません。</p>
    </>}
    {controls.length > 0 && <>
      <h3>ラベルをシャッフルした対照</h3>
      {controls.some(([, value]) => value.leak_suspected && (value.test_runs ?? 0) >= enoughRuns) && <p className="error">正解を並べ替えても成績が高い条件があります。正解が特徴量に漏れていないか調べてください。</p>}
      <DataTable columns={["範囲", "判定窓", "条件", "本来の AUC", "対照の平均", "対照の最大", "本来以上の回数", "判定"]}
        rows={controls.map(([name, value]) => [...conditionCells(name), value.auc, value.shuffled_auc_mean, value.shuffled_auc_max,
          value.status === "measured" ? `${value.at_least_actual} / ${value.shuffles}` : null,
          value.status !== "measured" ? controlLabels[value.status] ?? value.status : (value.test_runs ?? 0) < enoughRuns ? `試行不足（${value.test_runs} 件）`
            : value.leak_suspected ? "リークの疑い" : "疑いなし"])} />
      <p className="muted">対照の平均は 0.5 付近が正常です。試験側が {enoughRuns} 件未満の間は大きくぶれるので判定しません。「疑いなし」はリークがないことの証明ではありません。</p>
    </>}
    {report.errors && <>
      <h3>誤判定と保留の確認</h3>
      <label>条件<select value={key} onChange={(event) => choose(event.target.value)}>{keys.map((name) =>
        <option key={name} value={name}>{conditionCells(name).join(" · ")}（{report.errors?.[name]?.length ?? 0} 件）</option>)}</select></label>
      {errors.length ? <div className="table-wrap"><table>
        <thead><tr><th>実験</th><th>種類</th><th>正解</th><th>判定</th><th>学習側から外れた特徴</th><th>元の記録</th></tr></thead>
        <tbody>{errors.map((row) => <tr key={row.session}>
          <td className="mono">{short(row.session)}</td><td>{errorLabels[row.kind] ?? row.kind}</td>
          <td>{categoryLabels[row.category] ?? row.category}{row.tool && ` · ${row.tool}`}</td><td>{row.r1 ?? "保留"}{row.r2 && ` · ${row.r2}`}</td>
          <td className="mono">{row.salient?.map((entry) => `${entry.feature} ${entry.z > 0 ? "+" : ""}${entry.z}σ`).join(", ") ?? "—"}</td>
          <td><a href={`/timeline?session=${row.session}`}>時系列</a><a href={`/traffic?session=${row.session}`}>リクエスト</a>
            <a href={`/network?session=${row.session}`}>フレーム</a>
            {row.reference && <a href={`/compare?left=${row.session}&right=${row.reference}`}>近い学習例との差分</a>}</td>
        </tr>)}</tbody></table></div> : <p className="empty">この条件に誤判定と保留はありません。</p>}
    </>}
    <details><summary>混同行列・母数・区間</summary><Json value={report.metrics} /></details>
  </>;
}

export function Evaluation({ user }: { user: Identity }) {
  const { runs } = useRuns();
  const [selected, setSelected] = useState<string[]>([]);
  const [jobs, setJobs] = useState<Array<{id:string;state:string;revealed_at:string|null}>>([]);
  const [job, setJob] = useState("");
  const [result, setResult] = useState<EvaluationResult>();
  const [model, setModel] = useState("logistic");
  const [holdout, setHoldout] = useState("");
  const [message, setMessage] = useState("");
  const load = () => api<typeof jobs>("/evaluations").then(setJobs);
  useEffect(() => {
    const refresh = () => void load().catch(() => undefined);
    refresh(); const id = setInterval(refresh, 2500); return () => clearInterval(id);
  }, []);
  useEffect(() => {
    setResult(undefined);
    if (!job) return;
    void api<EvaluationResult>(`/evaluations/${job}`).then(setResult).catch(() => undefined);
  }, [job, jobs.find((entry) => entry.id === job)?.state]);
  return <main className="workspace"><div className="page-heading"><h1>盲検評価</h1></div>
    <Guide />
    {message && <p className="notice" role="status">{message}</p>}
    {user.role !== "viewer" && <Section title="評価対象">
      <RunPicker runs={runs.filter((row) => ["SEALED","INCOMPLETE"].includes(row.state))} chosen={selected} choose={setSelected} />
      <div className="capture-fields">
        <label>判定の方法<select value={model} onChange={(event) => setModel(event.target.value)}>
          {Object.entries(modelLabels).map(([value, name]) => <option key={value} value={value}>{name}</option>)}</select></label>
        <label>学習に使わず「未知」として試すツール（任意）<input value={holdout} onChange={(event) => setHoldout(event.target.value)} /></label>
      </div>
      <button className="primary" disabled={!selected.length} onClick={() => void mutate<{job_id:string}>(
        user,"/evaluations",{session_ids:selected,r1_model:model,holdout_tool:holdout || null},
      ).then((value) => { setJob(value.job_id); void load(); setMessage("評価ジョブを開始しました。"); })
        .catch(() => setMessage("評価ジョブを作成できませんでした。"))}>評価ジョブを開始</button>
    </Section>}
    <Section title="評価結果">
      <label>評価ジョブ<select value={job} onChange={(event) => setJob(event.target.value)}>
        <option value="">選択</option>{jobs.map((entry) => <option key={entry.id} value={entry.id}>{short(entry.id)} · {outcomeLabel(entry.state)}</option>)}
      </select></label>
      {result && !result.report && <>
        <p>予測固定済み。正解は非公開です。</p>
        <DataTable columns={["範囲", "判定窓", "条件", "状態", "入力の特徴", "学習", "検証", "試験", "除外"]}
          rows={Object.entries(result.validation).map(([key, value]) => [...conditionCells(key), validationLabels[value.status] ?? value.status,
            value.clues === "used" ? "使用" : value.clues ? "未記録の試行があり不使用" : null, value.training, value.validation, value.test,
            Object.keys(result.exclusion[key.replace(":no_agent", "")] ?? {}).length])} />
        {user.role !== "viewer" && <button onClick={() => void mutate(user,`/evaluations/${job}/reveal`,{})
          .then(() => api<EvaluationResult>(`/evaluations/${job}`)).then(setResult)
          .catch(() => setMessage("正解を解除できませんでした。"))}>正解を開示して採点</button>}
      </>}
      {result?.report && <EvaluationReport report={result.report} />}
    </Section>
  </main>;
}

interface SearchRow { request_id: string; session_id: string; route: string; method: string; timed_ms: number; status: number | null }
export function Analysis({ user }: { user: Identity }) {
  const route = location.pathname;
  const { runs, reload } = useRuns();
  const [session, setSession] = useState("");
  const [term, setTerm] = useState("");
  const [status, setStatus] = useState("");
  const [sql, setSql] = useState("SELECT method, status, count(*) AS requests FROM traffic GROUP BY method,status ORDER BY requests DESC");
  const [saved, setSaved] = useState<Array<{id:string;name:string;query:string}>>([]);
  const [results, setResults] = useState<SearchRow[]>();
  const [query, setQuery] = useState("");
  const [more, setMore] = useState(false);
  const [output, setOutput] = useState<unknown>();
  const [choices, setChoices] = useState<string[]>([]);
  const [embedding, setEmbedding] = useState(false);
  const [format, setFormat] = useState("zip");
  const [file, setFile] = useState<File>();
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  const [name, setName] = useState("");
  useEffect(() => { if (route === "/sql") void api<typeof saved>("/sql/saved").then(setSaved).catch(() => undefined); }, [route]);
  async function action(work: () => Promise<unknown>) {
    setBusy(true); setMessage("");
    try { await work(); } catch { setMessage("結果を取得できませんでした。入力と対象範囲を確認してください。"); }
    finally { setBusy(false); }
  }
  const title = route === "/sql" ? "読み取り専用 SQL" : route === "/behavior" ? "行動分析と異常探索" : route === "/imports" ? "記録の取込" : "HTTP 横断検索";
  return <main className="workspace">
    <div className="page-heading"><h1>{title}</h1></div>
    <Guide />
    {message && <p className="notice" role="status">{message}</p>}
    <Section title={{"/sql": "クエリ", "/behavior": "分析対象", "/imports": "取り込むファイル"}[route] ?? "検索条件"}>
      {["/sql","/search","/imports"].includes(route) && <RunSelect runs={runs} value={session} select={setSession} title="対象実験（任意）" />}
      {route === "/search" && <>
        <div className="actions"><label>パス・メソッド<input value={term} onChange={(e) => setTerm(e.target.value)} /></label>
          <label>HTTP ステータス<input type="number" min={100} max={599} value={status} onChange={(e) => setStatus(e.target.value)} /></label>
          <button className="primary" disabled={busy} onClick={() => void action(async () => {
            const params = new URLSearchParams({term}); if (session) params.set("session_id",session); if (status) params.set("status",status);
            setQuery(params.toString()); const rows = await api<SearchRow[]>(`/search?${params}`);
            setResults(rows); setMore(rows.length === 100);
          })}>検索</button></div>
        {!results?.length ? <p className="empty">{results ? "条件に一致するリクエストはありません。" : "条件を指定して検索してください。空欄のままなら新しい順に表示します。"}</p>
          : <div className="table-wrap"><table><thead><tr><th>実験</th><th>リクエスト</th><th>応答</th><th>所要</th></tr></thead>
          <tbody>{results.map((row) => <tr key={row.request_id}><td className="mono">{short(row.session_id)}</td>
            <td><a href={`/traffic?session=${row.session_id}&request=${row.request_id}`}>{row.method} {row.route}</a></td>
            <td><HttpStatus value={row.status} /></td><td>{row.timed_ms} ms</td></tr>)}</tbody></table></div>}
        {more && results && <button disabled={busy} onClick={() => void action(async () => {
          const rows = await api<SearchRow[]>(`/search?${query}&offset=${results.length}`);
          const known = new Set(results.map((row) => row.request_id));
          setResults([...results, ...rows.filter((row) => !known.has(row.request_id))]); setMore(rows.length === 100);
        })}>さらに読み込む</button>}
      </>}
      {route === "/sql" && <>
        <label>SQL（登録ビュー traffic）<textarea className="code-input" spellCheck={false} rows={6} value={sql} onChange={(e) => setSql(e.target.value)} /></label>
        <div className="actions"><button className="primary" disabled={busy} onClick={() => void action(async () => {
          setOutput(await mutate(user,"/sql",{query:sql,session_ids:session ? [session] : []}));
        })}>実行</button>
          <label>保存したクエリ<select value="" onChange={(event) => setSql(saved.find((item) => item.id === event.target.value)?.query || sql)}>
            <option value="">選択</option>{saved.map((item) => <option key={item.id} value={item.id}>{item.name}</option>)}
          </select></label>
          {user.role !== "viewer" && <><label>クエリ名<input value={name} onChange={(e) => setName(e.target.value)} /></label>
            <button disabled={busy || !name} onClick={() => void action(async () => {
              await mutate(user,"/sql/saved",{name,query:sql}); setSaved(await api<typeof saved>("/sql/saved"));
            })}>保存</button></>}
        </div>
      </>}
      {route === "/behavior" && <>
        <RunPicker runs={runs} chosen={choices} choose={setChoices} />
        <label className="check-label"><input type="checkbox" checked={embedding} onChange={(e) => setEmbedding(e.target.checked)} />UMAP を計算</label>
        <button className="primary" disabled={busy || !choices.length || user.role === "viewer"} onClick={() => void action(async () => {
          setOutput(await mutate(user,"/analytics/behavior",{session_ids:choices,embedding}));
        })}>比較・異常・HDBSCAN を計算</button>
      </>}
      {route === "/imports" && <div className="actions">
        <label>形式<select value={format} onChange={(event) => setFormat(event.target.value)}>
          <option value="zip">標準 ZIP</option><option value="pcap">PCAP / PCAPNG</option>
          <option value="zeek">Zeek NDJSON</option><option value="suricata">Suricata NDJSON</option>
        </select></label>
        <label>ローカルファイル<input type="file" onChange={(event) => setFile(event.target.files?.[0])} /></label>
        <button className="primary" disabled={!file || busy || user.role !== "admin"} onClick={() => void action(async () => {
          const data = new FormData(); if (file) data.set("file",file);
          const suffix = session ? `?session_id=${session}` : "";
          setOutput(await api(`/imports/${format}${suffix}`,{method:"POST",body:data,headers:{"X-CSRF-Token":user.csrf_token}}));
          await reload();
        })}>隔離して取込</button>
      </div>}
    </Section>
    {output !== undefined && <AnalysisResult route={route} output={output} />}
  </main>;
}

interface Behavior {
  summaries: Record<string, {explored?: Array<{place:string; requests:number; paths:number|null}>; count:number; entropy:number; interval_median:number|null; interval_deviation:number|null;
    routes:Record<string,number>; transitions:Record<string,Record<string,number>>; transition_counts:Record<string,Record<string,number>>;
    rhythm:{samples:number; p50:number|null; p95:number|null; bins:{edges:number[]; counts:number[]}}}>;
  comparisons: Array<{left:string; right:string; route_jaccard:number|null; sequence_distance:number|null; timing_dtw:number|null}>;
  anomalies: Array<{session_id:string; route:string}>;
  clusters: Array<{session_id:string; cluster:number; position:[number,number]|null}> | null;
}

function AnalysisResult({ route, output }: { route: string; output: unknown }) {
  if (route === "/sql") {
    const table = output as {columns:string[]; rows:unknown[][]; truncated:boolean; input_truncated:boolean};
    return <Section title="結果" aside={<small>{table.rows.length} 行</small>}>
      {(table.truncated || table.input_truncated) && <p className="notice">{table.input_truncated ? "新しい 20,000 件のリクエストだけを対象にしました。" : ""}
        {table.truncated ? "先頭の 1,000 行だけを表示しています。" : ""}</p>}
      {table.rows.length ? <DataTable columns={table.columns} rows={table.rows} /> : <p className="empty">該当する行はありません。</p>}
    </Section>;
  }
  if (route === "/imports") {
    const done = output as {session_id:string; records:number};
    return <Section title="結果"><p>{done.records.toLocaleString()} 件の記録を取り込みました。</p>
      <p><a href={`/sessions?session=${done.session_id}`}>取り込んだ実験 {short(done.session_id)} を開く</a></p></Section>;
  }
  const result = output as Behavior;
  const cluster = new Map(result.clusters?.map((entry) => [entry.session_id, entry.cluster]));
  return <>
    <Section title="実験ごとの特徴"><DataTable columns={["実験", "リクエスト", "経路エントロピー", "間隔の中央値（秒）", "間隔の標準偏差", "クラスタ"]}
      rows={Object.entries(result.summaries).map(([id, item]) => [short(id), item.count, item.entropy, item.interval_median,
        item.interval_deviation, cluster.get(id) === -1 ? "外れ値" : cluster.get(id)])} />
      {!result.clusters && <p className="muted">実験数が足りないため、クラスタは計算していません。</p>}</Section>
    {Object.values(result.summaries).some((item) => item.explored?.length) && <Section title="サイト外の探索">
      <DataTable columns={["実験", "探索のリクエスト", "全体に占める割合", "異なるパス", "探した場所（試した順）"]} rows={Object.entries(result.summaries).map(([id, item]) => {
        const found = item.explored ?? [];
        const requests = found.reduce((sum, entry) => sum + entry.requests, 0);
        return [short(id), requests, percent(item.count ? requests / item.count : null),
          found.some((entry) => entry.paths == null) ? null : found.reduce((sum, entry) => sum + entry.paths!, 0),
          found.map((entry) => `${placeLabel(entry.place).replace("サイト外：", "")} ${entry.requests}`).join(" → ") || "なし"];
      })} />
      <p className="muted">サイトにないパスは、種類ごとにまとめて比べます。1 件ずつのパスは「攻撃の全体像」と「HTTP 通信」で見られます。</p>
    </Section>}
    <Rhythm summaries={result.summaries} />
    {result.clusters?.some((entry) => entry.position) && <Section title="実験の近さ（UMAP）">
      <Scatter label="UMAP による実験の配置" points={result.clusters.flatMap((entry) => entry.position ? [{
        id:entry.session_id, name:short(entry.session_id), hollow:entry.cluster === -1, x:entry.position[0], y:entry.position[1],
        group:entry.cluster === -1 ? "外れ値" : `クラスタ ${entry.cluster}`}] : [])} />
      <p className="muted">近い点ほど特徴が似ています。軸に単位はなく、離れた点どうしの距離は比べられません。中抜きの点は外れ値です。クラスタ番号は上の表と一致します。</p>
    </Section>}
    {result.comparisons.length > 0 && <Section title="先頭の実験との比較"><DataTable columns={["実験", "経路の一致（Jaccard）", "順序の差（編集距離）", "間隔の差（DTW）"]}
      rows={result.comparisons.map((item) => [short(item.right), item.route_jaccard, item.sequence_distance, item.timing_dtw])} /></Section>}
    {result.anomalies.length > 0 && <Section title="1 つの実験だけに現れた経路"><DataTable columns={["実験", "パス"]}
      rows={[...new Map(result.anomalies.map((item) => [`${item.session_id} ${item.route}`, [short(item.session_id), placeLabel(item.route)]])).values()]} /></Section>}
    <details><summary>すべての計算結果（JSON）</summary><Json value={output} /></details>
  </>;
}

const binNames = (edges: number[]) => [`${edges[0]}未満`, ...edges.slice(0, -1).map((edge, index) => `${edge}〜${edges[index + 1]}`),
  `${edges[edges.length - 1]}以上`];

function Rhythm({ summaries }: { summaries: Behavior["summaries"] }) {
  const ids = Object.keys(summaries);
  const [chosen, choose] = useState("");
  const id = ids.includes(chosen) ? chosen : ids[0];
  if (!id) return null;
  const item = summaries[id];
  const bins = binNames(item.rhythm.bins.edges).map((name, index) => ({ name, value: item.rhythm.bins.counts[index] }));
  const routes = Object.entries(item.routes).sort((a, b) => b[1] - a[1]).map(([name]) => name);
  const names = routes.slice(0, 10);
  const pairs = Object.entries(item.transition_counts).flatMap(([from, edges]) => Object.entries(edges).map(([to, count]) =>
    [from, to, count, percent(item.transitions[from][to])] as const)).sort((a, b) => b[2] - a[2]);
  return <Section title="通信の間隔と遷移" aside={ids.length > 1 && <label>表示する実験<select value={id} onChange={(event) => choose(event.target.value)}>
    {ids.map((value) => <option key={value} value={value}>{short(value)}</option>)}</select></label>}>
    {item.rhythm.samples ? <>
      <h3>リクエストどうしの間隔（秒）</h3>
      <p className="muted">{item.rhythm.samples.toLocaleString()} 間隔 · 中央値 {item.rhythm.p50?.toFixed(3)} 秒 · 95 パーセンタイル {item.rhythm.p95?.toFixed(3)} 秒</p>
      <Columns label="リクエストの間隔の分布" unit="回" items={bins} />
      <h3>次に訪れたパスの割合</h3>
      <p className="heatmap-scale">0%<i aria-hidden="true" />100%{routes.length > names.length && ` · リクエストの多い ${names.length} パスだけを表示（全 ${routes.length} パス）`}</p>
      <Heatmap label="パスの遷移" names={names} title={placeLabel} value={(from, to) => item.transitions[from]?.[to] ?? 0}
        count={(from, to) => item.transition_counts[from]?.[to] ?? 0} />
      <details><summary>表で表示</summary><div className="split">
        <DataTable columns={["間隔（秒）", "回数"]} rows={bins.map((bin) => [bin.name, bin.value])} />
        <DataTable columns={["元", "先", "回数", "割合"]} rows={pairs.map(([from, to, count, share]) => [placeLabel(from), placeLabel(to), count, share])} />
      </div></details>
    </> : <p className="empty">リクエストが 2 件以上ある実験で表示します。</p>}
  </Section>;
}

interface LectureState {
  revision:number; session_id:string|null; cursor:number; paused:boolean; language:"ja"|"en";
  theme:"dark"|"light"; text_scale:number; stop_kind:string|null; events:EventRow[];
}

export function Lecture({ user }: {user:Identity}) {
  const { runs } = useRuns();
  const [screen, setScreen] = useState<LectureState>();
  const [message, setMessage] = useState("");
  const [visibleOnly, setVisibleOnly] = useState(false);
  useEffect(() => {
    const refresh = () => void api<LectureState>("/present").then(setScreen).catch(() => setMessage("講義状態を取得できませんでした。"));
    refresh(); const timer = setInterval(refresh,2200); return () => clearInterval(timer);
  },[]);
  async function change(changeSet:Partial<LectureState>) {
    if (!screen) return;
    const { revision, events, ...values } = screen;
    void events;
    try { setScreen(await mutate<LectureState>(user,"/present",{...values,...changeSet,expected_rev:revision},"PUT")); }
    catch { setMessage("講義表示が別の画面で更新されました。"); }
  }
  const english=screen?.language==="en";
  const word= (jp:string,en:string) => english ? en : jp;
  if (!screen) return <main className="workspace"><p role="status">{message || "講義表示を読み込み中…"}</p></main>;
  const controls=user.role==="admin" && !visibleOnly;
  return <main className={`workspace lecture lecture-${screen.theme} lecture-scale-${screen.text_scale}`}>
    <div className="page-heading"><h1>{word("講義表示","Classroom")}</h1>
      <div className="actions"><Chip tone={screen.paused ? "warn" : "good"}>{screen.paused ? word("停止","Paused") : word("表示中","Showing")}</Chip>
        <button onClick={() => void document.documentElement.requestFullscreen?.()}>{word("全画面","Fullscreen")}</button>
        {user.role==="admin" && <button onClick={() => setVisibleOnly(!visibleOnly)}>{visibleOnly ? word("講師操作","Instructor controls") : word("受講者表示","Audience view")}</button>}
      </div>
    </div>
    {message && <p className="notice" role="status">{message}</p>}
    {controls && <Guide />}
    {controls && <Section title={word("講師操作","Instructor controls")}>
      <div className="actions">
        <RunSelect runs={runs} value={screen.session_id || ""} select={(value) => void change({session_id:value || null,cursor:0,paused:true})} title={word("実験","Session")} closed />
        <button disabled={!screen.session_id} onClick={() => void change({cursor:screen.cursor+1,paused:false})}>{word("1 件進める","Next event")}</button>
        <button onClick={() => void change({paused:!screen.paused})}>{screen.paused ? word("表示を再開","Resume") : word("表示を停止","Pause")}</button>
        <label>{word("停止条件","Stop after")}<select value={screen.stop_kind || ""} onChange={(event) => void change({stop_kind:event.target.value || null})}>
          <option value="">{word("指定なし","None")}</option><option value="waf.decision">WAF</option>
          <option value="application.lesson_effect">{word("確認済み影響","Confirmed effect")}</option>
          <option value="config.applied">{word("設定変更","Configuration")}</option>
        </select></label>
        <label>{word("言語","Language")}<select value={screen.language} onChange={(event) => void change({language:event.target.value as "ja"|"en"})}>
          <option value="ja">日本語</option><option value="en">English</option></select></label>
        <label>{word("テーマ","Theme")}<select value={screen.theme} onChange={(event) => void change({theme:event.target.value as "dark"|"light"})}>
          <option value="dark">Dark</option><option value="light">Light</option></select></label>
        <label>{word("文字サイズ","Text size")}<select value={screen.text_scale} onChange={(event) => void change({text_scale:Number(event.target.value)})}>
          {[100,125,150,175,200].map((value) => <option key={value} value={value}>{value}%</option>)}</select></label>
      </div>
    </Section>}
    <Section title={word("イベント","Events")}>
      {screen.events.length ? <div className="table-wrap"><table>
        <thead><tr><th>#</th><th>{word("時刻","Time")}</th><th>{word("種別","Event")}</th><th>{word("観測","Observation")}</th></tr></thead>
        <tbody>{screen.events.map((event) => <tr key={event.seq}>
          <td>{event.seq}</td><td>{date(event.observed_at)}</td><td>{english ? event.kind : kindLabel(event.kind)}</td>
          <td>{String(event.data.route ?? event.data.action ?? event.data.decision ?? "—")}</td>
        </tr>)}</tbody>
      </table></div> : <p className="empty">{word("表示できるイベントがありません。","No events are shown yet.")}</p>}
    </Section>
  </main>;
}

const reportTypes: Record<string,string> = {
  html:"実験レポート（HTML）",pdf:"実験レポート（PDF）",png:"品質グラフ（PNG）",svg:"品質グラフ（SVG）",
  notebook:"分析例（Jupyter）",athena:"Athena DDL",zeek:"Zeek 形式",opensearch:"OpenSearch Bulk",
  otlp:"OpenTelemetry JSON",
};

export function Operations({ user }: {user:Identity}) {
  const { runs } = useRuns();
  const [session, setSession] = useState("");
  const [selection, setSelection] = useState<string[]>([]);
  const [addon, setAddon] = useState<{local_summary:boolean}>();
  const [output, setOutput] = useState<unknown>();
  const [audit, setAudit] = useState<Array<{id:number;observed_at:string;actor:string|null;action:string;outcome:string}>>([]);
  const [message, setMessage] = useState("");
  const settings = location.pathname === "/settings";
  useEffect(() => {
    void api<{local_summary:boolean}>("/extensions").then(setAddon).catch(() => undefined);
    if (settings && user.role === "admin") void api<typeof audit>("/settings/audit").then(setAudit).catch(() => undefined);
  },[settings,user.role]);
  const saved=runs.filter((run) => ["SEALED", "INCOMPLETE"].includes(run.state));
  return <main className="workspace"><div className="page-heading"><h1>{settings ? "運用と監査" : "レポートと分析連携"}</h1></div>
    <Guide />
    {message && <p className="notice" role="status">{message}</p>}
    <Section title={settings ? "対象の実験" : "保存済みの実験"}>
      <RunSelect runs={runs} value={session} select={setSession} title="実験" closed />
      {session && <div className="link-grid">{Object.entries(reportTypes).map(([format,text]) =>
        <a key={format} className="button" href={`/api/v1/reports/${session}?format=${format}`}><Icon name="import" />{text}</a>)}</div>}
    </Section>
    {user.role==="admin" && <Section title="一括出力">
      <div className="actions">{saved.map((run) => <label className="check-label" key={run.id}><input type="checkbox"
        checked={selection.includes(run.id)} onChange={(event) => setSelection(event.target.checked
          ? [...selection,run.id] : selection.filter((id) => id!==run.id))} />{short(run.id)}</label>)}</div>
      <button disabled={!selection.length} onClick={() => void mutate<{jobs:string[]}>(user,"/exports/batch",selection)
        .then(async (batch) => {
          setMessage(`ZIP の出力を ${batch.jobs.length} 件受け付けました。`);
          const settled=[];
          for (const job of batch.jobs) {
            let result = await api<{state:string;download?:string}>(`/jobs/${job}`);
            for (let attempt=0; ["queued", "running"].includes(result.state) && attempt<250; attempt++) {
              await new Promise((resolve) => setTimeout(resolve,400));
              result=await api<typeof result>(`/jobs/${job}`);
            }
            settled.push({job,...result});
          }
          setOutput(settled);
        }).catch(() => setMessage("出力に失敗しました。"))}>標準 ZIP を一括作成</button>
    </Section>}
    {settings && <Section title="任意拡張">
      <p>ローカル LLM の根拠付き要約 <Chip tone={addon?.local_summary ? "good" : "plain"}>{addon?.local_summary ? "有効" : "無効"}</Chip></p>
      {user.role==="admin" && <button disabled={!addon?.local_summary || !session} onClick={() => void mutate(
        user,"/extensions/summary",{session_id:session},
      ).then(setOutput).catch(() => setMessage("有効なローカルモデルの応答を取得できませんでした。"))}>保存済みイベントを要約</button>}
    </Section>}
    {Array.isArray(output) ? <Section title="出力結果">
      <ul className="plain-list">{output.map((entry: {job:string; state:string; download?:string}) => <li key={entry.job}>
        {entry.download ? <a href={entry.download}>ZIP をダウンロード</a> : outcomeLabel(entry.state)}</li>)}</ul>
    </Section> : output!==undefined && <Section title="根拠付き要約"><Json value={output} /></Section>}
    {settings && user.role==="admin" && <Section title="操作監査">
      <div className="table-wrap"><table><thead><tr><th>時刻（JST）</th><th>実行者</th><th>操作</th><th>結果</th></tr></thead>
        <tbody>{audit.map((item) => <tr key={item.id}><td>{date(item.observed_at)}</td><td>{item.actor ?? "—"}</td>
          <td className="mono">{item.action}</td><td><Outcome value={item.outcome} /></td></tr>)}</tbody></table></div>
    </Section>}
  </main>;
}

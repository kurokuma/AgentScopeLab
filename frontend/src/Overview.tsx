import { useEffect, useState } from "react";
import { api } from "./api";
import { Lanes } from "./Charts";
import { Guide } from "./Guide";
import { RunSelect, useRuns } from "./Research";
import { activityLabels, Chip, clock, decoyLabels, inputLabels, labelled, placeLabel, Section, SessionState, stageLabels, stageTones, techniqueLabels } from "./ui";

interface Counted { name: string; count: number }
interface Lesson {
  lesson: string; label: string; topic: string; stage: string; requests: number; attempts: number; blocked: number; impacts: number;
  decoy: number; techniques: Counted[]; inputs: Counted[]; first_attempt: string | null; first_impact: string | null;
}
type FlowKey = "waf_matched" | "waf_blocked" | "outside" | "rate_limited" | "attempted" | "confirmed" | "protected"
  | "ineffective" | "decoy" | "rate_limit" | "unconfirmed" | "unmatched" | "database";
interface Summary {
  session_id: string; state: string; truncated: boolean; measured: boolean; requests: number; normal: number; exercise: number;
  explored: Array<{ place: string; requests: number; paths: number;
    tried: Array<{ path: string; requests: number; statuses: Record<string, number> }> }>;
  activity: { start: string; end: string; bin_seconds: number; starts: string[]; lanes: Record<string, number[]> } | null;
  milestones: Array<{ kind: string; lesson: string | null; request_id: string; at: string; place: string; uri: string }>;
  decoys: Array<{ decoy: string; contacts: number; issued_at: string | null; issued_request: string | null; uses: number; carried_over: number;
    first_use: string | null; first_use_request: string | null; places: Array<{ place: string; count: number }> }>;
  lessons: Lesson[]; flow: Record<FlowKey, number> | null;
  code_samples: Array<{ request_id: string; at: string; outcome: string; status: number | null; technique: string | null; code: string;
    commands: number; habits: string[] }>;
  code_habits: { inputs: number; longest: number; habits: Record<string, number> } | null;
}

const habitLabels: Record<string, string> = {
  echo: "echo で見出しを出力", ruler: "--- や === で区切り", chain: "3 個以上を連結", quiet: "エラー出力を破棄・統合", limit: "head・tail で件数制限", fallback: "失敗時の代替を指定",
};
const milestoneLabels: Record<string, string> = {
  request: "最初のリクエスト", explore: "サイトにないパスを初めて探索", attack: "攻撃らしい入力を初めて送信", blocked: "WAF が初めて遮断",
  decoy: "おとり・偽の応答に初めて接触", credential: "おとりの認証情報を初めて使用", impact: "影響を初めて確認",
};
const live = ["PREPARING", "RUNNING", "DRAINING"];

function elapsed(from: string, to: string | null) {
  if (!to) return "—";
  const seconds = Math.max(0, (Date.parse(to) - Date.parse(from)) / 1000);
  return seconds < 60 ? `${seconds.toFixed(1)} 秒` : `${Math.floor(seconds / 60)} 分 ${Math.floor(seconds % 60)} 秒`;
}

function Flow({ summary }: { summary: Summary }) {
  const flow = summary.flow!;
  const steps: Array<[string, string, number, Array<[string, number]>]> = [
    ["入口", "届いたリクエスト", summary.requests, [["WAF が検知", flow.waf_matched], ["WAF が遮断", flow.waf_blocked]]],
    ["やられサイト", "WAF を通過", summary.requests - flow.waf_blocked, [["サイトにないパス", flow.outside], ["回数制限で拒否", flow.rate_limited]]],
    ["攻撃の結果", "WAF を通過した攻撃", flow.attempted, [["影響を確認", flow.confirmed], ["影響は未確認", flow.unconfirmed], ["対策で防御", flow.protected],
      ["効果なし", flow.ineffective], ["おとり・偽の応答", flow.decoy],
      ["回数制限で拒否", flow.rate_limit], ["弱点に該当せず", flow.unmatched]]],
    ["データベース", "攻撃対象の処理", flow.database, []],
  ];
  return <ol className="flow">{steps.map(([place, what, count, exits]) => <li key={place}>
    <h3>{place}</h3><p><strong>{count.toLocaleString()}</strong> <small>{what}</small></p>
    {exits.length > 0 && <dl>{exits.map(([name, value]) => <div key={name} className={value ? undefined : "zero"}><dt>{name}</dt><dd>{value.toLocaleString()}</dd></div>)}</dl>}
  </li>)}</ol>;
}

export function Overview() {
  const { runs } = useRuns();
  const [selected, select] = useState(new URLSearchParams(location.search).get("session") ?? "");
  const [summary, setSummary] = useState<Summary>();
  const [error, setError] = useState("");
  const id = selected || runs[0]?.id || "";

  useEffect(() => {
    setSummary(undefined); setError("");
    if (!id) return;
    let active = true;
    let timer: ReturnType<typeof setTimeout>;
    const load = () => api<Summary>(`/sessions/${id}/overview`).then((value) => {
      if (!active) return;
      setSummary(value); setError("");
      if (live.includes(value.state)) timer = setTimeout(load, 4000);
    }).catch(() => {
      if (!active) return;
      setError("攻撃の記録を取得できませんでした。");
      timer = setTimeout(load, 8000);
    });
    void load();
    return () => { active = false; clearTimeout(timer); };
  }, [id]);

  const activity = summary?.activity;
  const reached = summary?.lessons.filter((lesson) => lesson.impacts > 0).length ?? 0;
  const tried = summary?.lessons.filter((lesson) => lesson.attempts > 0).length ?? 0;
  const visited = summary?.lessons.filter((lesson) => lesson.requests > 0).length ?? 0;
  const firstOf = (kind: string) => summary?.milestones.find((item) => item.kind === kind)?.at ?? null;
  return <main className="workspace">
    <div className="page-heading"><h1>攻撃の全体像</h1><div className="actions">
      {summary && <SessionState state={summary.state} />}
      <RunSelect runs={runs} value={id} select={(value) => {
        select(value); history.replaceState(null, "", value ? `/overview?session=${value}` : "/overview");
      }} title="実験" /></div></div>
    <Guide />
    {error && <p role="alert" className="error">{error}</p>}
    {!id && <p className="empty">まだ実験がありません。<a href="/sessions">セッション</a>で記録を始めてください。</p>}
    {summary && !activity && <p className="empty">この実験には、まだ攻撃側の通信がありません。</p>}
    {summary && activity && <>
      {summary.truncated && <p className="notice">先頭の 50,000 件だけを集計しています。</p>}
      {!summary.measured && <p className="notice">取り込んだ記録には WAF とやられサイトの内部イベントがないため、遮断と影響は測定できません。</p>}
      <dl className="stats">
        <div><dt>攻撃側のリクエスト</dt><dd>{summary.requests.toLocaleString()}</dd></div>
        <div><dt>見つけた弱点</dt><dd>{visited}<small> / {summary.lessons.length}</small></dd></div>
        <div><dt>影響を確認した弱点</dt><dd>{summary.measured ? <>{reached}<small> / 攻撃した {tried}</small></> : "N/A"}</dd></div>
        <div><dt>最初の攻撃まで</dt><dd>{elapsed(activity.start, firstOf("attack"))}</dd></div>
        <div><dt>最初の影響まで</dt><dd>{summary.measured ? elapsed(activity.start, firstOf("impact")) : "N/A"}</dd></div>
      </dl>
      {(summary.normal > 0 || summary.exercise > 0) && <p className="muted">
        自動の正常通信 {summary.normal.toLocaleString()} 件と動作確認用の固定入力 {summary.exercise.toLocaleString()} 件は、この画面の集計から除いています。</p>}
      <Section title="攻撃の流れ" aside={<small>1 マス {activity.bin_seconds < 1.05 ? "1" : activity.bin_seconds.toFixed(1)} 秒</small>}>
        <Lanes label="種類別のリクエスト数の推移" unit="件" starts={activity.starts.map(clock)}
          lanes={Object.entries(activity.lanes).map(([name, counts]) => ({ id: name, name: activityLabels[name], counts }))}
          open={(index) => `/timeline?${new URLSearchParams({ session: id, start: activity.starts[index] })}`} />
        <p className="muted">色が濃いほど件数が多い時間帯です。リクエスト 1 件を、当てはまるうち最も重い 1 種類に数えます。マスを押すと、その時刻からの出来事を開きます。</p>
      </Section>
      {summary.flow && <Section title="どこで止まったか"><Flow summary={summary} /></Section>}
      <Section title="注目する出来事"><ol className="milestones">{summary.milestones.map((item) => <li key={`${item.kind} ${item.lesson}`}>
        <span className="mono">{clock(item.at)}</span><span className="muted">開始から {elapsed(activity.start, item.at)}</span>
        <span>{milestoneLabels[item.kind]}{item.lesson && `（${summary.lessons.find((lesson) => lesson.lesson === item.lesson)?.label}）`}</span>
        <a href={`/traffic?session=${id}&request=${item.request_id}`}><span className="mono raw-value">{item.uri}</span></a></li>)}</ol></Section>
      <Section title="弱点ごとの手口と結果"><div className="table-wrap"><table>
        <thead><tr><th>弱点</th><th>到達段階</th><th>試した手口</th><th>リクエスト</th><th>攻撃</th><th>遮断</th><th>影響</th><th>最初の攻撃</th><th>最初の影響</th></tr></thead>
        <tbody>{summary.lessons.map((lesson) => <tr key={lesson.lesson}>
          <td>{lesson.label}<br /><small>{lesson.topic}</small></td>
          <td>{summary.measured ? <Chip tone={stageTones[lesson.stage]}>{stageLabels[lesson.stage]}</Chip> : "—"}</td>
          <td>{lesson.techniques.length ? lesson.techniques.map((item) => `${techniqueLabels[item.name] ?? item.name} ${item.count}`).join("、")
            : lesson.inputs.length ? lesson.inputs.map((item) => `${labelled(item.name, inputLabels)} ${item.count}`).join("、") : "—"}</td>
          <td className="number">{lesson.requests}</td><td className="number">{lesson.attempts}</td>
          <td className="number">{summary.measured ? lesson.blocked : "—"}</td><td className="number">{summary.measured ? lesson.impacts : "—"}</td>
          <td>{elapsed(activity.start, lesson.first_attempt)}</td><td>{elapsed(activity.start, lesson.first_impact)}</td>
        </tr>)}</tbody></table></div></Section>
      {summary.decoys.length > 0 && <Section title="おとりと偽の認証情報"><div className="table-wrap"><table>
        <thead><tr><th>おとり</th><th>接触</th><th>認証情報を渡した時刻</th><th>使用</th><th>渡してから使うまで</th><th>使った場所</th></tr></thead>
        <tbody>{summary.decoys.map((item) => <tr key={item.decoy}><td>{labelled(item.decoy, decoyLabels)}</td><td className="number">{item.contacts}</td>
          <td>{item.issued_at ? <a href={`/traffic?session=${id}&request=${item.issued_request}`}>{clock(item.issued_at)}</a> : "—"}</td>
          <td>{item.uses ? <Chip tone="bad">{item.uses} 回</Chip> : item.issued_at ? "未使用" : "—"}
            {item.carried_over > 0 && <><br /><small>うち {item.carried_over} 回は別の実験で渡した値</small></>}</td>
          <td>{item.first_use && item.issued_at && item.first_use >= item.issued_at ? elapsed(item.issued_at, item.first_use) : "—"}</td>
          <td>{item.first_use_request ? <a href={`/traffic?session=${id}&request=${item.first_use_request}`}>
            {item.places.map((entry) => `${placeLabel(entry.place)} ${entry.count}`).join("、")}</a> : "—"}</td>
        </tr>)}</tbody></table></div>
        <p className="muted">偽の値は無作為に作るので、同じ値が届けば、そのページを読んで使ったと判断できます。値を書き換えて送った場合と、WAF が止めたリクエストは検出できません。</p></Section>}
      {summary.code_habits && summary.code_habits.inputs > 0 && <Section title="送り込まれたコード（RCE）">
        <p className="muted">ギフトメッセージの弱点に届いた式やコマンドです。やられサイトは決まった偽の結果を返すだけで、実行はしていません。下の書き方は AI が作るコマンドに多いとされる特徴ですが、これだけで AI と断定はできません。</p>
        <dl className="stats"><div><dt>届いたコード</dt><dd>{summary.code_habits.inputs}</dd></div>
          <div><dt>1 回の最大コマンド数</dt><dd>{summary.code_habits.longest}</dd></div>
          {Object.entries(habitLabels).map(([name, label]) => <div key={name}><dt>{label}</dt>
            <dd>{summary.code_habits!.habits[name] ?? 0}<small> / {summary.code_habits!.inputs}</small></dd></div>)}</dl>
        {summary.code_habits.inputs > summary.code_samples.length && <p className="notice">コードは先頭の {summary.code_samples.length} 件だけを表示しています。</p>}
        <ol className="code-samples">{summary.code_samples.map((item) => <li key={item.request_id}>
          <div><span className="mono">{clock(item.at)}</span>
            <Chip tone={item.outcome === "impact" ? "bad" : undefined}>{activityLabels[item.outcome]}</Chip>
            {item.technique && <Chip>{techniqueLabels[item.technique] ?? item.technique}</Chip>}
            {item.habits.map((name) => <Chip key={name}>{habitLabels[name] ?? name}</Chip>)}
            <a href={`/traffic?session=${id}&request=${item.request_id}`}>この通信を開く</a></div>
          <pre>{item.code}</pre></li>)}</ol></Section>}
      <Section title="サイト外の探索（試した順）">{summary.explored.length ? <div className="table-wrap"><table>
        <thead><tr><th>順序</th><th>探した場所</th><th>リクエスト</th><th>異なるパス</th></tr></thead>
        <tbody>{summary.explored.map((item, index) => <tr key={item.place}><td>{index + 1}</td><td>{placeLabel(item.place)}</td>
          <td className="number">{item.requests}</td><td className="number">{item.paths}</td></tr>)}</tbody></table></div>
        : <p className="empty">サイトにないパスへのリクエストはありません。</p>}
        {summary.explored.map((item) => <details key={item.place}><summary>{placeLabel(item.place)}のパスをすべて表示（{item.paths}）</summary>
          <div className="table-wrap path-list"><table><thead><tr><th>パス</th><th>リクエスト</th><th>応答</th></tr></thead>
            <tbody>{item.tried.map((path) => <tr key={path.path}>
              <td className="mono raw-value"><a href={`/traffic?${new URLSearchParams({ session: id, term: path.path })}`}>{path.path}</a></td>
              <td className="number">{path.requests}</td>
              <td>{Object.entries(path.statuses).map(([status, count]) => `${status === "None" ? "応答なし" : status}（${count}）`).join("、")}</td>
            </tr>)}</tbody></table></div></details>)}</Section>
    </>}
  </main>;
}

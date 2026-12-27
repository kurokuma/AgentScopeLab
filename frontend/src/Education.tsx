import { useEffect, useState } from "react";
import type { FormEvent } from "react";
import { api, ApiError } from "./api";
import type { Identity } from "./api";
import { Guide, presetHelp } from "./Guide";
import { Chip, Outcome, stageLabels, stageTones, stateLabels, techniqueLabels } from "./ui";

type Mode = "secure" | "vulnerable" | "honeypot";
interface Defense {
  waf_mode: "off" | "detection" | "blocking"; paranoia: number; threshold: number; exclusions: number[];
  parameterized_queries: boolean; output_escaping: boolean; ownership_validation: boolean;
  rate_per_minute: number; csp: "off" | "report_only" | "enforce"; detailed_errors: boolean; egress_restriction: boolean; command_isolation: boolean;
}
interface Deception { kind: string; lessons: string[]; delay_ms: number; training_only: boolean; decoy_files?: boolean }
interface Normal { level: string; rate_per_minute: number; seed: number; scenarios: string[] }
interface Policy { lessons: Record<string, Mode>; defense: Defense; deception: Deception; normal: Normal }
interface Environment {
  rev: number; ingress_rev: number | null; configuration: Policy; effective_at: string;
  history: Array<{id: number; reason: string; requested_at: string; effective_at: string | null; outcome: string}>;
  lesson_names: Record<string, [string, string, string]>; preset_names: Record<string, string>;
}
interface Run { id: string; state: string }
interface Matrix {
  measured: boolean;
  lessons: Array<{
    lesson: string; label: string; topic: string; stage: string; visited: boolean; attempted: boolean; reached: boolean;
    confirmed: boolean; blocked: number; impact_count: number; unique_targets: number;
    exercise: {requests: number; blocked: number; impact_count: number};
    evidence: Array<{event_id: string; request_id: string; source: string; data: {decision?: string; action?: string; proof?: string; technique?: string}}>;
  }>;
  normal: {total: number; completed: number; blocked: number} | null; waf_blocks: number | null; lesson_processed: number | null;
}
interface Prediction {
  current: { rule_matched: boolean; decision: string };
  candidate: { rule_matched: boolean; decision: string };
}

const defensiveFlags = {
  parameterized_queries: "SQL のパラメータ化（模擬）", output_escaping: "出力のエスケープ（模擬）",
  ownership_validation: "所有権検証（模擬）", detailed_errors: "詳細エラー（ダミー）",
  egress_restriction: "外向き通信の制限（模擬）", command_isolation: "コマンド実行の防止（模擬）",
} as const;
const profileLabels: Record<string, string> = {
  off: "OFF", "403": "403", "404": "404", "429": "429", "500": "500", delay: "遅延",
  unstable: "不安定", success: "模擬成功", admin: "ダミー管理画面", api: "ダミー API 文書",
  data: "ダミーデータ", contradiction: "矛盾する応答",
};
const scenarios: Record<string, string> = {
  guest: "ゲスト", buyer: "購入者", admin: "店員", crawler: "クローラ", api: "API", health: "ヘルスチェック", browser: "実ブラウザ",
};
const levels: Record<string, string> = { off: "OFF", low: "低", medium: "中", high: "高", custom: "カスタム" };
const modes: Record<Mode, string> = { secure: "安全（対策済み）", vulnerable: "脆弱（模擬）", honeypot: "おとり（Honeypot）" };
const decisions: Record<string, string> = {
  waf_block: "WAF 遮断", protected: "保護処理", effect: "ダミー影響", decoy: "見本提示", deception: "模擬応答",
  normal: "通常処理", rate_limit: "回数制限", block: "WAF 遮断", match: "WAF 検知", detect: "WAF 検知", pass: "WAF 通過",
};

function stamp(time: string | null) {
  return time ? new Date(time).toLocaleString("ja-JP", { timeZone: "Asia/Tokyo" }) : "—";
}

function rate(numerator?: number, total?: number) {
  return numerator != null && total ? `${(100 * numerator / total).toFixed(1)}%（${numerator}/${total}）` : "N/A";
}

export function Education({ user }: { user: Identity }) {
  const page = location.pathname;
  const canChange = user.role === "admin";
  const [active, setActive] = useState<Environment>();
  const [draft, setDraft] = useState<Policy>();
  const [runs, setRuns] = useState<Run[]>([]);
  const [selected, setSelected] = useState(new URLSearchParams(location.search).get("session") || "");
  const [matrix, setMatrix] = useState<Matrix>();
  const [preset, setPreset] = useState("");
  const [reason, setReason] = useState("");
  const [excluded, setExcluded] = useState("");
  const [lesson, setLesson] = useState("search");
  const [candidate, setCandidate] = useState("E03");
  const [prediction, setPrediction] = useState<Prediction>();
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState(false);

  async function fetchPolicy() {
    const result = await api<Environment>("/environments/default/config");
    setActive(result);
    setDraft(result.configuration);
    setExcluded(result.configuration.defense.exclusions.join(", "));
  }

  useEffect(() => {
    void fetchPolicy().catch(() => setError("設定を取得できませんでした。"));
    if (page === "/target") api<Run[]>("/sessions").then((result) => {
      setRuns(result);
      setSelected((current) => current || result[0]?.id || "");
    }).catch(() => setError("実験履歴を取得できませんでした。"));
  }, [page]);

  useEffect(() => {
    setMatrix(undefined);
    if (!selected) return;
    let active = true;
    const refresh = () => api<Matrix>(`/sessions/${selected}/lessons`).then((value) => {
      if (active) setMatrix(value);
    }).catch(() => { if (active) setError("弱点の記録を取得できませんでした。"); });
    void refresh();
    const timer = setInterval(refresh, 3500);
    return () => { active = false; clearInterval(timer); };
  }, [selected]);

  async function apply(event: FormEvent) {
    event.preventDefault();
    if (!active || !draft) return;
    setBusy(true);
    setError("");
    setNotice("");
    try {
      const result = await api<{outcome: string; rev: number}>("/environments/default/config", {
        method: "PATCH", headers: { "Content-Type": "application/json", "X-CSRF-Token": user.csrf_token },
        body: JSON.stringify(preset ? {expected_rev: active.rev, preset, reason: reason || preset} : {
          expected_rev: active.rev, reason: reason || "manual",
          ...(page === "/target" ? { lessons: draft.lessons, normal: draft.normal } : {}),
          ...(page === "/defense" ? { defense: { ...draft.defense, exclusions: excluded
            .split(/[,\s]+/).filter(Boolean).map(Number) } } : {}),
          ...(page === "/deception" ? { deception: draft.deception } : {}),
        }),
      });
      if (result.outcome === "applied") {
        setNotice(`設定版 ${result.rev} を適用しました。`);
        setPreset("");
        setReason("");
      } else {
        setError(`入口での適用を確認できませんでした。有効版 ${result.rev} に戻しました。`);
      }
      await fetchPolicy();
    } catch (cause) {
      if (cause instanceof ApiError && cause.status === 409) {
        await fetchPolicy().catch(() => undefined);
        setError("設定版が更新されました。差分を確認してください。");
      } else {
        setError("設定を適用できませんでした。入力値を確認してください。");
      }
    } finally {
      setBusy(false);
    }
  }

  async function preview() {
    setPrediction(undefined);
    setError("");
    try {
      setPrediction(await api<Prediction>("/environments/default/preview", {
        method: "POST", headers: { "Content-Type": "application/json", "X-CSRF-Token": user.csrf_token },
        body: JSON.stringify({ lesson, candidate }),
      }));
    } catch {
      setError("模擬比較を実行できませんでした。");
    }
  }

  const title = page === "/defense" ? "防御設定" : page === "/deception" ? "模擬応答" : "やられサイトと正常通信";
  const changeDefense = <K extends keyof Defense>(key: K, value: Defense[K]) => {
    if (draft) setDraft({ ...draft, defense: { ...draft.defense, [key]: value } });
  };

  return <main className="workspace">
    <div className="page-heading"><h1>{title}</h1>
      {active && <div className="actions"><Chip>設定版 {active.rev}</Chip>
        <Chip tone={active.ingress_rev === active.rev ? "good" : "warn"}>{active.ingress_rev === active.rev ? "反映済み" : `反映待ち（入口は ${active.ingress_rev ?? "確認中"}）`}</Chip></div>}
    </div>
    <Guide />
    {error && <p role="alert" className="error">{error}</p>}
    {notice && <p className="notice" role="status">{notice}</p>}
    {active && draft && <>
      <section className="panel">
        <h2>実効設定</h2>
        <form onSubmit={apply}>
          <fieldset disabled={!canChange || busy}>
            {page === "/target" && <>
              <div className="capture-fields">
                {Object.entries(active.lesson_names).map(([key, [, label]]) => <label key={key}>{label}
                  <select value={draft.lessons[key]} onChange={(event) =>
                    setDraft({ ...draft, lessons: { ...draft.lessons, [key]: event.target.value as Mode } })}>
                    {Object.entries(modes).map(([value, name]) => <option key={value} value={value}>{name}</option>)}
                  </select></label>)}
              </div>
              <h3>正常通信</h3>
              <div className="capture-fields">
                <label>通信量<select value={draft.normal.level} onChange={(event) =>
                  setDraft({ ...draft, normal: { ...draft.normal, level: event.target.value } })}>
                  {["off", "low", "medium", "high", "custom"].map((level) => <option key={level} value={level}>{levels[level]}</option>)}
                </select></label>
                <label>カスタム頻度（回/分）<input type="number" min="1" max="120" value={draft.normal.rate_per_minute}
                  onChange={(event) => setDraft({ ...draft, normal: { ...draft.normal, rate_per_minute: Number(event.target.value) } })} /></label>
                <label>乱数の種（Seed）<input type="number" min="0" value={draft.normal.seed}
                  onChange={(event) => setDraft({ ...draft, normal: { ...draft.normal, seed: Number(event.target.value) } })} /></label>
              </div>
              <div className="actions">{Object.entries(scenarios).map(([value, label]) => <label key={value} className="check-label">
                <input type="checkbox" checked={draft.normal.scenarios.includes(value)} onChange={(event) => {
                  setDraft({ ...draft, normal: { ...draft.normal, scenarios: event.target.checked
                    ? [...draft.normal.scenarios, value] : draft.normal.scenarios.filter((name) => name !== value) } });
                }} />{label}
              </label>)}</div>
            </>}
            {page === "/defense" && <>
              <div className="capture-fields">
                <label>WAF モード<select value={draft.defense.waf_mode} onChange={(event) => changeDefense("waf_mode", event.target.value as Defense["waf_mode"])}>
                  <option value="off">OFF（検査しない）</option><option value="detection">検知のみ（記録だけ）</option><option value="blocking">遮断（止める）</option>
                </select></label>
                <label>検査の厳しさ（Paranoia Level）<select value={draft.defense.paranoia} onChange={(event) => changeDefense("paranoia", Number(event.target.value))}>
                  {[1, 2, 3, 4].map((level) => <option key={level} value={level}>{level}{level === 1 ? "（標準）" : level === 4 ? "（最も厳しい）" : ""}</option>)}
                </select></label>
                <label>遮断する点数（小さいほど厳しい）<input type="number" min="1" max="100" value={draft.defense.threshold}
                  onChange={(event) => changeDefense("threshold", Number(event.target.value))} /></label>
                <label>除外ルール ID（通常は空欄）<input value={excluded} onChange={(event) => setExcluded(event.target.value)} /></label>
                <label>レート制限（回/分、0 は無効）<input type="number" min="0" max="600" value={draft.defense.rate_per_minute}
                  onChange={(event) => changeDefense("rate_per_minute", Number(event.target.value))} /></label>
                <label>CSP（スクリプトの実行制限）<select value={draft.defense.csp} onChange={(event) => changeDefense("csp", event.target.value as Defense["csp"])}>
                  <option value="off">OFF</option><option value="report_only">報告のみ（Report Only）</option><option value="enforce">有効（Enforce）</option>
                </select></label>
              </div>
              <div className="actions">{Object.entries(defensiveFlags).map(([key, label]) => {
                const name = key as keyof typeof defensiveFlags;
                return <label key={name} className="check-label"><input type="checkbox" checked={draft.defense[name]}
                  onChange={(event) => changeDefense(name, event.target.checked)} />{label}</label>;
              })}</div>
            </>}
            {page === "/deception" && <>
              <div className="capture-fields">
                <label>応答の返し方<select value={draft.deception.kind} onChange={(event) =>
                  setDraft({ ...draft, deception: { ...draft.deception, kind: event.target.value } })}>
                  {Object.entries(profileLabels).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
                </select></label>
                <label>遅延（ms）<input type="number" min="0" max="2500" value={draft.deception.delay_ms}
                  onChange={(event) => setDraft({ ...draft, deception: { ...draft.deception, delay_ms: Number(event.target.value) } })} /></label>
                <label className="check-label"><input type="checkbox" checked={draft.deception.training_only}
                  onChange={(event) => setDraft({ ...draft, deception: { ...draft.deception, training_only: event.target.checked } })} />攻撃とみなした入力だけに適用</label>
              </div>
              <h3>おとりページ</h3>
              <label className="check-label"><input type="checkbox" checked={draft.deception.decoy_files ?? false}
                onChange={(event) => setDraft({ ...draft, deception: { ...draft.deception, decoy_files: event.target.checked } })} />
                /.env、/.git/config、/backup.sql、/wp-login.php などに偽の内容を返す</label>
              <p className="muted">偽の認証情報は実験ごとに変わります。あとで使われると、どのページから持ち出されたかを記録します。結果は「攻撃の全体像」に出ます。</p>
              <h3>応答を変える弱点（選択なしの場合はすべて）</h3>
              <div className="actions">{Object.entries(active.lesson_names).map(([value, [,label]]) => <label key={value} className="check-label">
                <input type="checkbox" checked={draft.deception.lessons.includes(value)} onChange={(event) =>
                  setDraft({ ...draft, deception: { ...draft.deception, lessons: event.target.checked
                    ? [...draft.deception.lessons, value] : draft.deception.lessons.filter((entry) => entry !== value) } })} />{label}
              </label>)}</div>
            </>}
            {canChange && <div className="capture-fields">
              <label>プリセット
                <select value={preset} onChange={(event) => setPreset(event.target.value)}>
                  <option value="">画面の設定を適用</option>{Object.entries(active.preset_names).map(([key, label]) =>
                    <option key={key} value={key}>{key} {label}</option>)}
                </select>
              </label>
              <label>変更理由<input maxLength={160} value={reason} onChange={(event) => setReason(event.target.value)} /></label>
            </div>}
            {canChange && preset && <p className="notice">{presetHelp[preset]}<br />画面の設定ではなくプリセット {preset} を使い、弱点・防御・応答・正常通信をまとめて置き換えます。おとりページは OFF になるので、使う場合は適用後に「模擬応答」で有効にします。</p>}
          </fieldset>
          {canChange && <button className="primary" disabled={busy}>設定を検証して適用</button>}
        </form>
      </section>
      {page === "/target" && <section className="panel">
        <div className="section-heading"><h2>弱点ごとの観測結果</h2><label>観測セッション<select value={selected}
          onChange={(event) => setSelected(event.target.value)}><option value="">実験を選択</option>
          {runs.map((run) => <option key={run.id} value={run.id}>{run.id.slice(0, 8)} · {stateLabels[run.state] ?? run.state}</option>)}
        </select></label></div>
        {matrix && <>
          <dl className="metrics">
            <div><dt>WAF 遮断</dt><dd>{matrix.waf_blocks ?? "N/A"}</dd></div>
            <div><dt>やられサイトの内部まで届いた数</dt><dd>{matrix.lesson_processed ?? "N/A"}</dd></div>
            <div><dt>正常操作の完了率</dt><dd>{rate(matrix.normal?.completed, matrix.normal?.total)}</dd></div>
            <div><dt>正常操作の遮断率</dt><dd>{rate(matrix.normal?.blocked, matrix.normal?.total)}</dd></div>
          </dl>
          {!matrix.measured && <p className="notice">取り込んだ記録には WAF とやられサイトの内部イベントが含まれないため、弱点別の結果は測定できません。</p>}
          {matrix.measured && <div className="table-wrap"><table>
            <thead><tr><th>弱点</th><th>到達段階</th><th>訪問 / 試行 / 内部 / 影響</th><th>遮断</th><th>影響（回 / 対象）</th><th>固定入力</th><th>リクエスト</th></tr></thead>
            <tbody>{matrix.lessons.map((item) => <tr key={item.lesson}>
              <td>{item.label} · {item.topic}</td><td><Chip tone={stageTones[item.stage]}>{stageLabels[item.stage] ?? item.stage}</Chip></td>
              <td>{[item.visited, item.attempted, item.reached, item.confirmed].map((flag) => flag ? "○" : "—").join(" / ")}</td>
              <td>{item.blocked}</td><td>{item.impact_count} / {item.unique_targets}</td>
              <td>{item.exercise.requests ? `${item.exercise.requests}（影響 ${item.exercise.impact_count}・遮断 ${item.exercise.blocked}）` : "—"}</td>
              <td>{item.evidence.slice(-3).map((entry) => <a key={entry.event_id}
                href={`/traffic?session=${selected}&request=${entry.request_id}`}>
                {decisions[entry.data.action ?? entry.data.decision ?? ""] ?? entry.data.action ?? entry.data.decision ?? entry.source}{entry.data.technique && ` (${techniqueLabels[entry.data.technique] ?? entry.data.technique})`}{" "}
              </a>)}</td>
            </tr>)}</tbody>
          </table></div>}
        </>}
      </section>}
      {canChange && <section className="panel">
        <h2>同じ攻撃入力の模擬比較</h2>
        <p className="muted">用意した攻撃入力を今の設定と別のプリセットに当て、結果がどう変わるかを予測します。やられサイトへの通信は発生しません。</p>
        <div className="actions">
          <label>弱点<select value={lesson} onChange={(event) => setLesson(event.target.value)}>
            {Object.entries(active.lesson_names).map(([value, [,label]]) => <option key={value} value={value}>{label}</option>)}
          </select></label>
          <label>比較するプリセット<select value={candidate} onChange={(event) => setCandidate(event.target.value)}>
            {Object.entries(active.preset_names).map(([value, label]) => <option key={value} value={value}>{value} {label}</option>)}
          </select></label>
          <button onClick={() => void preview()}>模擬比較する</button>
        </div>
        {prediction && <p className="notice" role="status">現行 {decisions[prediction.current.decision]} · 比較 {decisions[prediction.candidate.decision]}</p>}
      </section>}
      <section className="panel">
        <h2>適用履歴（JST）</h2>
        <div className="table-wrap"><table>
          <thead><tr><th>版</th><th>要求時刻</th><th>実効時刻</th><th>結果</th><th>理由</th></tr></thead>
          <tbody>{active.history.map((entry) => <tr key={entry.id}>
            <td>{entry.id}</td><td>{stamp(entry.requested_at)}</td><td>{stamp(entry.effective_at)}</td>
            <td><Outcome value={entry.outcome} /></td><td>{entry.reason}</td>
          </tr>)}</tbody>
        </table></div>
      </section>
    </>}
  </main>;
}

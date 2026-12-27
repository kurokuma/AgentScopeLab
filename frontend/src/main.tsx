import { useCallback, useEffect, useState } from "react";
import type { FormEvent } from "react";
import { createRoot } from "react-dom/client";
import { api, ApiError, onSessionEnd } from "./api";
import type { Health, Identity } from "./api";
import { Sessions } from "./Sessions";
import { Traffic } from "./Traffic";
import { Network } from "./Network";
import { Replay } from "./Replay";
import { Education } from "./Education";
import { Overview } from "./Overview";
import { Analysis, Evaluation, Lecture, Operations, Research, Timeline } from "./Research";
import { FirstRun, Guide } from "./Guide";
import { Chip, Icon, SessionState } from "./ui";
import type { IconName } from "./ui";
import "./style.css";

const componentNames: Record<string, string> = { api: "管理 API", postgres: "観測データベース" };
const roles = { admin: "管理者", researcher: "研究者", viewer: "受講者" };
const dateFormat = new Intl.DateTimeFormat("ja-JP", {
  dateStyle: "medium", timeStyle: "medium", timeZone: "Asia/Tokyo",
});
const navigation: Array<[string, Array<[string, string, IconName]>]> = [
  ["観測", [
    ["/dashboard", "稼働状況", "pulse"], ["/overview", "攻撃の全体像", "route"], ["/sessions", "セッション", "flask"], ["/traffic", "HTTP 通信", "swap"],
    ["/network", "パケットと接続", "network"], ["/replay", "再生", "play"],
  ]],
  ["やられサイトと防御", [["/target", "やられサイト", "book"], ["/defense", "防御", "shield"], ["/deception", "模擬応答", "mask"]]],
  ["研究", [
    ["/compare", "実験行列・比較", "compare"], ["/timeline", "多層タイムライン", "timeline"],
    ["/evaluations", "盲検評価", "target"], ["/behavior", "行動分析", "scatter"],
  ]],
  ["記録の活用", [
    ["/search", "検索", "search"], ["/sql", "SQL", "code"], ["/imports", "取込", "import"],
    ["/present", "講義", "screen"], ["/reports", "レポート", "report"], ["/settings", "運用と監査", "sliders"],
  ]],
];

function Login({ onLogin }: { onLogin: (identity: Identity) => void }) {
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState("");

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const data = new FormData(event.currentTarget);
    setSubmitting(true);
    setError("");
    try {
      const identity = await api<Identity>("/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(Object.fromEntries(data)),
      });
      onLogin(identity);
    } catch (cause) {
      if (cause instanceof ApiError && cause.status === 401) setError("ユーザー名またはパスワードを確認してください。");
      else if (cause instanceof ApiError && cause.status === 429) setError("試行回数の上限に達しました。時間をおいて再試行してください。");
      else setError("ログインできませんでした。接続先と管理系の稼働状況を確認してください。");
    } finally {
      setSubmitting(false);
    }
  }

  return <main className="login-layout">
    <div className="login-intro">
      <span className="brand"><Icon name="pulse" />AgentScope Lab</span>
      <svg className="trace" viewBox="0 0 800 260" aria-hidden="true">
        <path d="M0 130h150l14-26 18 52 14-26h90l16-96 26 190 22-128 14 34h120l12-20 14 40 12-20h100l18-64 22 116 16-52h118" />
        <path d="M0 30h800M0 130h800M0 230h800M100 0v260M300 0v260M500 0v260M700 0v260" />
      </svg>
      <p>わざと弱点を持たせたやられサイトを AI ツールに攻撃させ、その通信を記録して、防御の効果や行動の特徴を比べる実験環境です。</p>
    </div>
    <section className="login" aria-labelledby="login-title">
      <h1 id="login-title">管理コンソール</h1>
      <form onSubmit={submit}>
        <label>ユーザー名<input name="username" autoComplete="username" required maxLength={48} /></label>
        <label>パスワード<input name="password" type="password" autoComplete="current-password" required maxLength={256} /></label>
        {error && <p className="error" role="alert">{error}</p>}
        <button className="primary" disabled={submitting}>{submitting ? "認証中…" : "ログイン"}</button>
      </form>
    </section>
  </main>;
}

interface RecentRun { id: string; state: string; created_at: string; configuration?: { demo?: boolean }; quality: { saved?: number } }
interface Collection { outside_session: number; unreadable_records: number; collector_ready: boolean }

function Dashboard({ user, onSessionEnded }: { user: Identity; onSessionEnded: () => void }) {
  const [health, setHealth] = useState<Health>();
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [runs, setRuns] = useState<RecentRun[]>();
  const [collection, setCollection] = useState<Collection>();

  useEffect(() => {
    const load = () => {
      void api<RecentRun[]>("/sessions").then(setRuns).catch(() => undefined);
      void api<Collection>("/collection/quality").then(setCollection).catch(() => undefined);
    };
    load();
    const timer = setInterval(load, 5000);
    return () => clearInterval(timer);
  }, []);

  useEffect(() => {
    let active = true;
    api<Health>("/health").then((result) => {
      if (active) setHealth(result);
    }).catch((cause) => {
      if (!active) return;
      if (cause instanceof ApiError && cause.status === 401) onSessionEnded();
      else setError("稼働状況を取得できませんでした。");
    });
    return () => { active = false; };
  }, [onSessionEnded]);

  async function refresh(record: boolean) {
    setBusy(true);
    setHealth(undefined);
    setError("");
    try {
      setHealth(await api<Health>(record ? "/health/checks" : "/health", record ? {
        method: "POST", headers: { "X-CSRF-Token": user.csrf_token },
      } : {}));
    } catch (cause) {
      if (cause instanceof ApiError && cause.status === 401) onSessionEnded();
      else setError("稼働確認に失敗しました。");
    } finally {
      setBusy(false);
    }
  }

  const checkedAt = health && dateFormat.format(new Date(health.checked_at));
  const auditedAt = health?.last_audited_check_at && dateFormat.format(new Date(health.last_audited_check_at));

  const running = runs?.find((run) => ["PREPARING", "RUNNING", "DRAINING"].includes(run.state));

  return <main className="workspace">
    <div className="page-heading">
      <h1>稼働状況</h1>
      <div className="actions">
        <button onClick={() => void refresh(false)} disabled={busy}>更新</button>
        {user.role === "admin" && <button className="primary" onClick={() => void refresh(true)} disabled={busy}>確認を記録</button>}
      </div>
    </div>
    <Guide />
    {error && <p className="error" role="alert">{error}</p>}
    <FirstRun />
    <dl className="stats">
      <div><dt>実験</dt><dd>{runs ? runs.length : "—"}{runs?.length === 100 && <small> 件以上</small>}</dd></div>
      <div><dt>保存した HTTP 通信</dt><dd>{runs ? runs.reduce((sum, run) => sum + (run.quality.saved ?? 0), 0).toLocaleString() : "—"}</dd></div>
      <div><dt>実験外の通信</dt><dd>{collection?.outside_session.toLocaleString() ?? "—"}</dd></div>
      <div><dt>読み取れなかった記録</dt><dd>{collection?.unreadable_records.toLocaleString() ?? "—"}</dd></div>
    </dl>
    <div className="columns">
      <section className="panel" aria-labelledby="status-title" aria-busy={busy}>
        <div className="section-heading"><h2 id="status-title">管理系</h2>
          <small>{checkedAt ? `${checkedAt} JST` : ""}</small>
        </div>
        {health ? <ul className="status-list">
          {health.components.map((component) => <li key={component.id}>
            <span>{componentNames[component.id] ?? component.id}</span>
            <span className="healthy"><i aria-hidden="true" />稼働中</span>
          </li>)}
          <li><span>HTTP 収集器</span>{collection ? <Chip tone={collection.collector_ready ? "good" : "warn"}>
            {collection.collector_ready ? "受付可" : "準備中"}</Chip> : "—"}</li>
        </ul> : <p className="muted" role="status">{error ? "状態不明" : "確認中…"}</p>}
        <p className="last-audit">最終確認記録 <span>{auditedAt ? `${auditedAt} JST` : "記録なし"}</span></p>
      </section>
      <section className="panel" aria-labelledby="recent-title">
        <div className="section-heading"><h2 id="recent-title">最近の実験</h2>
          {running ? <a href={`/sessions?session=${running.id}`}>記録中の実験を開く</a> : <a href="/sessions">すべて表示</a>}</div>
        {runs?.length ? <div className="table-wrap"><table>
          <thead><tr><th>実験</th><th>攻撃</th><th>状態</th><th>リクエスト</th><th>作成（JST）</th></tr></thead>
          <tbody>{runs.slice(0, 8).map((run) => <tr key={run.id}>
            <td><a className="mono" href={`/sessions?session=${run.id}`}>{run.id.slice(0, 8)}</a></td>
            <td><a href={`/overview?session=${run.id}`}>全体像</a></td>
            <td><SessionState state={run.state} /> {run.configuration?.demo && <Chip>デモ</Chip>}</td>
            <td>{run.quality.saved ?? "—"}</td><td>{dateFormat.format(new Date(run.created_at))}</td>
          </tr>)}</tbody>
        </table></div> : <p className="empty">{runs ? "まだ実験がありません。新しい実験を作成すると、ここに表示されます。" : "読み込み中…"}</p>}
      </section>
    </div>
  </main>;
}

type Theme = "light" | "dark";
const systemDark = matchMedia("(prefers-color-scheme: dark)");

function readTheme(): Theme | undefined {
  try {
    const saved = localStorage.getItem("agentscope-theme");
    return saved === "light" || saved === "dark" ? saved : undefined;
  } catch { return undefined; }
}

function ThemeButton() {
  const [theme, setTheme] = useState<Theme>(readTheme() ?? (systemDark.matches ? "dark" : "light"));
  const next = theme === "dark" ? "light" : "dark";
  const title = next === "dark" ? "ダークテーマに切り替え" : "ライトテーマに切り替え";
  return <button className="icon-button quiet" title={title} aria-label={title} onClick={() => {
    setTheme(next);
    document.documentElement.dataset.theme = next;
    try { localStorage.setItem("agentscope-theme", next); } catch { /* The choice lasts until reload. */ }
  }}><Icon name={next === "dark" ? "moon" : "sun"} /></button>;
}

function Page({ path, user, onSessionEnded }: { path: string; user: Identity; onSessionEnded: () => void }) {
  switch (path) {
    case "/sessions": return <Sessions user={user} />;
    case "/traffic": return <Traffic />;
    case "/network": return <Network user={user} />;
    case "/replay": return <Replay />;
    case "/target": case "/defense": case "/deception": return <Education user={user} />;
    case "/compare": return <Research user={user} />;
    case "/overview": return <Overview />;
    case "/timeline": return <Timeline user={user} />;
    case "/evaluations": return <Evaluation user={user} />;
    case "/search": case "/sql": case "/behavior": case "/imports": return <Analysis user={user} />;
    case "/present": return <Lecture user={user} />;
    case "/reports": case "/settings": return <Operations user={user} />;
    default: return <Dashboard user={user} onSessionEnded={onSessionEnded} />;
  }
}

/** Follow links between console pages without reloading, so fonts, theme and login state stay in place. */
function useAddress() {
  const read = () => location.pathname + location.search;
  const [address, setAddress] = useState(read);
  useEffect(() => {
    const sync = () => setAddress(read());
    const follow = (event: MouseEvent) => {
      const link = event.target instanceof Element ? event.target.closest("a") : null;
      if (!link || event.defaultPrevented || event.button || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey
        || link.target || link.origin !== location.origin || link.pathname.startsWith("/api/")) return;
      event.preventDefault();
      if (link.pathname + link.search !== read()) history.pushState(null, "", link.href);
      sync();
      scrollTo(0, 0);
    };
    document.addEventListener("click", follow);
    window.addEventListener("popstate", sync);
    return () => { document.removeEventListener("click", follow); window.removeEventListener("popstate", sync); };
  }, []);
  return address;
}

function App() {
  const [user, setUser] = useState<Identity | null>();
  const [error, setError] = useState("");
  const [ending, setEnding] = useState(false);
  const [menu, setMenu] = useState(false);
  const address = useAddress();
  const path = address.split("?")[0];
  const current = navigation.flatMap(([, items]) => items).find(([href]) => href === path)?.[0] ?? "/dashboard";
  const endSession = useCallback(() => setUser(null), []);
  useEffect(() => onSessionEnd(endSession), [endSession]);
  useEffect(() => setMenu(false), [address]);
  useEffect(() => {
    const name = navigation.flatMap(([, items]) => items).find(([href]) => href === current)?.[1];
    document.title = `${user ? name : "ログイン"} | AgentScope Lab`;
  }, [current, user]);

  useEffect(() => {
    api<Identity>("/auth/me").then(setUser).catch((cause) => {
      setUser(null);
      if (!(cause instanceof ApiError) || cause.status !== 401) setError("管理 API に接続できませんでした。");
    });
  }, []);

  async function logout() {
    if (!user) return;
    setEnding(true);
    setError("");
    try {
      await api("/auth/logout", { method: "POST", headers: { "X-CSRF-Token": user.csrf_token } });
      endSession();
    } catch (cause) {
      if (cause instanceof ApiError && cause.status === 401) endSession();
      else setError("ログアウトに失敗しました。再試行してください。");
    } finally {
      setEnding(false);
    }
  }

  if (!user) return <>
    {error && <p className="global-error error" role="alert">{error}</p>}
    {user === null ? <Login onLogin={(identity) => { setError(""); setUser(identity); }} />
      : <main className="workspace"><p className="muted" role="status">接続を確認中…</p></main>}
  </>;

  return <div className="shell">
    <div className="mobile-bar">
      <a className="brand" href="/dashboard"><Icon name="pulse" />AgentScope Lab</a>
      <button className="icon-button quiet" aria-label="メニューを開く" aria-expanded={menu} onClick={() => setMenu(true)}><Icon name="menu" /></button>
    </div>
    {menu && <button className="scrim" aria-label="メニューを閉じる" onClick={() => setMenu(false)} />}
    <aside className={menu ? "sidebar open" : "sidebar"} onKeyDown={(event) => { if (event.key === "Escape") setMenu(false); }}>
      <a className="brand" href="/dashboard"><Icon name="pulse" />AgentScope Lab</a>
      <nav className="nav" aria-label="管理メニュー">
        {navigation.map(([group, items]) => <div key={group}>
          <div className="nav-title">{group}</div>
          {items.map(([href, name, icon]) => <a key={href} href={href} aria-current={href === current ? "page" : undefined}>
            <Icon name={icon} />{name}</a>)}
        </div>)}
      </nav>
      <div className="account">
        <div className="account-row"><span>{user.username}<small>{roles[user.role]}</small></span><span className="account-buttons"><ThemeButton />
          <button className="icon-button quiet" aria-label="ログアウト" title="ログアウト" disabled={ending} onClick={() => void logout()}><Icon name="exit" /></button></span></div>
      </div>
    </aside>
    <div>
      {error && <p className="global-error error" role="alert">{error}</p>}
      <Page key={address} path={path} user={user} onSessionEnded={endSession} />
    </div>
  </div>;
}

const savedTheme = readTheme();
if (savedTheme) document.documentElement.dataset.theme = savedTheme;
createRoot(document.getElementById("root")!).render(<App />);

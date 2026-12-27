import { useEffect, useMemo, useRef, useState } from "react";
import { kinds } from "./Scope";
import type { Verdict } from "./Transaction";
import { kindOf, readable, reason } from "./verdict";
import { activityLabels, labelled, pathLabels } from "./ui";

/** A request of a saved experiment. `ms` is its place on the replay clock. */
export interface Shot { ms: number; at: string; method: string; uri: string; agent?: string; place?: string; verdict?: Verdict | null }
interface Move { ms: number; at: string; kind: string; tool: number; target: number; text: string; request: string; first?: string }
interface Scene { moves: Move[]; tools: string[]; targets: string[]; totals: Uint32Array[] }
interface Flight { move: Move; born: number }
interface Mark { at: number; kind: string; text: string }
interface Banner { id: number; kind: string; title: string; move: Move; at: number }

const flightTime = 560;
const maximumFlights = 900;
const serious = new Set(["attack", "credential", "blocked", "impact"]);
const rank = (kind: string) => kinds.indexOf(kind);
const firsts: Record<string, string> = {
  attack: "最初の攻撃らしい入力", credential: "偽の認証情報を使用", blocked: "WAF が遮断", impact: "影響を確認", decoy: "おとりに接触",
};

/** Names a program by its User-Agent without the remark in brackets, and a browser by its own name. */
function toolName(agent?: string) {
  if (!agent) return "名乗りなし";
  return /(?:Edg|Firefox|Chrome)\/\d+/.exec(agent)?.[0] ?? agent.split(" (")[0].slice(0, 60);
}

/** The most frequent names keep a row of their own. The others share the last one. */
function rows(names: string[], weight: (index: number) => number, limit: number) {
  const totals = new Map<string, number>();
  names.forEach((name, index) => totals.set(name, (totals.get(name) ?? 0) + weight(index)));
  const ordered = [...totals].sort((left, right) => right[1] - left[1]).map(([name]) => name);
  const kept = ordered.length > limit ? [...ordered.slice(0, limit - 1), "その他"] : ordered;
  const index = new Map(kept.map((name, position) => [name, position]));
  return { kept, find: (name: string) => index.get(name) ?? kept.length - 1 };
}

function compose(shots: Shot[]): Scene {
  const verdictKinds = shots.map((shot) => kindOf(shot.verdict));
  const toolNames = shots.map((shot) => toolName(shot.agent));
  const targetNames = shots.map((shot) => {
    const path = readable(shot.uri.split("?")[0]);
    return shot.place === "known" || shot.verdict?.decoy && shot.verdict.activity !== "credential" ? path
      : shot.place ? labelled(shot.place, pathLabels) : path;
  });
  const tools = rows(toolNames, () => 1, 6);
  // Places that were attacked come before those that were only looked at, however often.
  const targets = rows(targetNames, (index) => serious.has(verdictKinds[index]) || shots[index].verdict?.decoy ? 10_000 : 1, 13);
  const seen = new Set<string>();
  const totals = kinds.map(() => new Uint32Array(shots.length + 1));
  const moves = shots.map((shot, index): Move => {
    const kind = verdictKinds[index];
    kinds.forEach((name, lane) => { totals[lane][index + 1] = totals[lane][index] + Number(name === kind); });
    const milestone = serious.has(kind) ? kind : shot.verdict?.decoy ? "decoy" : "";
    const first = milestone && !seen.has(milestone) ? firsts[milestone] : undefined;
    if (milestone) seen.add(milestone);
    return { ms: shot.ms, at: shot.at, kind, tool: tools.find(toolNames[index]), target: targets.find(targetNames[index]),
      text: reason(shot.verdict, shot.place), request: `${shot.method} ${readable(shot.uri)}`, first };
  });
  return { moves, tools: tools.kept, targets: targets.kept, totals };
}

/** Counts the requests up to a position. */
function reached(moves: Move[], position: number) {
  let low = 0, high = moves.length;
  while (low < high) {
    const middle = (low + high) >> 1;
    if (moves[middle].ms <= position) low = middle + 1;
    else high = middle;
  }
  return low;
}

const between = (from: number, to: number, share: number) => {
  const rest = 1 - share; // A cubic curve that leaves and arrives level.
  return from * (rest ** 3 + 3 * rest * rest * share) + to * (3 * rest * share * share + share ** 3);
};
const across = (from: number, to: number, share: number) => {
  const rest = 1 - share, middle = (from + to) / 2;
  return from * rest ** 3 + 3 * middle * (rest * rest * share + rest * share * share) + to * share ** 3;
};

/** Every line that flies is one recorded request, from the program that sent it to the place it asked for. */
export function Stage({ shots, position, playing, lane, wall }: {
  shots: Shot[]; position: number; playing: boolean; lane?: string; wall: boolean;
}) {
  const scene = useMemo(() => compose(shots), [shots]);
  const count = reached(scene.moves, position);
  const canvas = useRef<HTMLCanvasElement>(null);
  const flights = useRef<Flight[]>([]);
  const done = useRef({ count: 0, hits: [] as number[], worst: [] as number[], sent: [] as number[] });
  const glow = useRef({ tools: [] as number[], targets: [] as Array<Mark | undefined>, wall: -1e9, alarm: -1e9 });
  const wake = useRef(() => {});
  const [banner, setBanner] = useState<Banner>();
  const shown = useRef<Banner>(undefined);

  function land(move: Move, now: number) {
    const state = done.current;
    state.hits[move.target] = (state.hits[move.target] ?? 0) + 1;
    state.worst[move.target] = Math.max(state.worst[move.target] ?? 0, rank(move.kind));
    const mark = glow.current.targets[move.target];
    if (!mark || now - mark.at > 500 || rank(move.kind) >= rank(mark.kind)) glow.current.targets[move.target] = { at: now, kind: move.kind, text: move.text };
    if (move.kind === "blocked") glow.current.wall = now;
    if (move.kind === "impact" && now - glow.current.alarm > 1000) glow.current.alarm = now; // At most one flash a second.
    const last = shown.current, age = last ? now - last.at : Infinity;
    if (move.first || move.kind === "impact" && age > 1500) {
      if (last && age < 1500 && rank(last.kind) > rank(move.kind)) return;
      shown.current = { id: (last?.id ?? 0) + 1, kind: move.kind, title: move.first ?? firsts.impact, move, at: now };
      setBanner(shown.current);
    }
  }

  useEffect(() => {
    done.current = { count: 0, hits: [], worst: [], sent: [] };
  }, [scene]);

  useEffect(() => {
    const state = done.current, now = performance.now();
    if (count === state.count && count) return;
    const continued = playing && count >= state.count;
    if (!continued) {
      // A jump: show the state at that point, and only the last request on its way.
      flights.current = []; glow.current.targets = []; shown.current = undefined; setBanner(undefined);
      Object.assign(state, { count: Math.max(0, count - 1), hits: [], worst: [], sent: [] });
      for (const move of scene.moves.slice(0, state.count)) {
        state.hits[move.target] = (state.hits[move.target] ?? 0) + 1;
        state.sent[move.tool] = (state.sent[move.tool] ?? 0) + 1;
        state.worst[move.target] = Math.max(state.worst[move.target] ?? 0, rank(move.kind));
      }
    }
    for (const move of scene.moves.slice(state.count, count)) {
      state.sent[move.tool] = (state.sent[move.tool] ?? 0) + 1;
      glow.current.tools[move.tool] = now;
      flights.current.push({ move, born: now });
    }
    state.count = count;
    while (flights.current.length > maximumFlights) land(flights.current.shift()!.move, now);
    wake.current();
  }, [scene, count, playing]);

  useEffect(() => {
    const element = canvas.current!;
    const context = element.getContext("2d")!;
    const style = getComputedStyle(element);
    const color = (name: string) => style.getPropertyValue(`--k-${name}`).trim();
    const colors = Object.fromEntries(kinds.map((kind) => [kind, color(kind)]));
    const [ground, grid, label, head] = ["ground", "grid", "label", "head"].map(color);
    const still = matchMedia("(prefers-reduced-motion: reduce)").matches;
    let frame = 0;

    function text(value: string, x: number, y: number, width: number) {
      let shortened = value;
      if (context.measureText(value).width > width) {
        while (shortened && context.measureText(`${shortened}…`).width > width) shortened = shortened.slice(0, -1);
        shortened += "…";
      }
      context.fillText(shortened, x, y);
    }

    function draw(now: number) {
      const { width, height } = element.getBoundingClientRect(), ratio = devicePixelRatio;
      if (element.width !== Math.round(width * ratio) || element.height !== Math.round(height * ratio)) {
        element.width = Math.round(width * ratio); element.height = Math.round(height * ratio);
      }
      const narrow = width < 620, { tools, targets } = scene, state = done.current;
      const left = narrow ? 96 : 250, right = width - (narrow ? 118 : 236), barrier = left + (right - left) * .72;
      const top = 34, usable = height - top - 14;
      const toolY = (index: number) => top + usable * (index + .5) / Math.max(1, tools.length);
      const targetY = (index: number) => top + usable * (index + .5) / Math.max(1, targets.length);
      const alarm = still ? 0 : Math.max(0, 1 - (now - glow.current.alarm) / 700);

      const waiting: Flight[] = [];
      for (const flight of flights.current) {
        if (still || now - flight.born >= flightTime * (flight.move.kind === "blocked" ? .72 : 1)) land(flight.move, now);
        else waiting.push(flight);
      }
      flights.current = waiting;

      context.setTransform(ratio, 0, 0, ratio, 0, 0);
      context.fillStyle = ground; context.fillRect(0, 0, width, height);
      if (alarm > .6) context.translate(Math.sin(now / 14) * 3 * alarm, 0);
      context.fillStyle = grid;
      for (let x = left; x <= right; x += (right - left) / 12) context.fillRect(Math.round(x), top, 1, usable);
      for (let row = 0; row <= 6; row++) context.fillRect(left, Math.round(top + usable * row / 6), right - left, 1);

      const family = style.fontFamily, size = narrow ? 11 : 12;
      context.font = `${size}px ${family}`; context.textBaseline = "middle"; context.textAlign = "left";
      context.fillStyle = label;
      context.fillText("攻撃元", 0, 14); context.fillText("標的", right + 14, 14);
      if (wall) {
        const hit = Math.max(0, 1 - (now - glow.current.wall) / 500);
        context.textAlign = "center"; context.fillText("WAF", barrier, 14);
        context.fillStyle = colors.blocked; context.globalAlpha = .35 + .65 * hit;
        context.fillRect(barrier - 1 - hit, top, 2 + 2 * hit, usable); context.globalAlpha = 1; context.textAlign = "left";
      }

      tools.forEach((name, index) => {
        const y = toolY(index), fresh = Math.max(0, 1 - (now - (glow.current.tools[index] ?? -1e9)) / 400);
        context.fillStyle = state.sent[index] ? style.color : label;
        text(name, 0, y - (narrow ? 7 : 0), left - (narrow ? 12 : 62));
        context.fillStyle = label;
        if (narrow) context.fillText((state.sent[index] ?? 0).toLocaleString(), 0, y + 7);
        else { context.textAlign = "right"; context.fillText((state.sent[index] ?? 0).toLocaleString(), left - 14, y); context.textAlign = "left"; }
        context.fillStyle = head; context.globalAlpha = .4 + .6 * fresh;
        context.fillRect(left - 5 - 2 * fresh, y - 5 - 2 * fresh, 5 + 4 * fresh, 10 + 4 * fresh); context.globalAlpha = 1;
      });

      context.globalCompositeOperation = "lighter"; context.lineCap = "butt";
      for (const { move, born } of flights.current) {
        const share = Math.min(1, (now - born) / flightTime), heavy = serious.has(move.kind);
        const from = toolY(move.tool), to = targetY(move.target), tail = Math.max(0, share - (heavy ? .3 : .18));
        context.strokeStyle = colors[move.kind];
        for (let part = 0; part < 6; part++) {
          const begin = tail + (share - tail) * part / 6, end = tail + (share - tail) * (part + 1) / 6;
          context.globalAlpha = (heavy ? .95 : .5) * (part + 1) / 6; context.lineWidth = heavy ? 2.6 : 1.3;
          context.beginPath(); context.moveTo(across(left, right, begin), between(from, to, begin));
          context.lineTo(across(left, right, end), between(from, to, end)); context.stroke();
        }
        context.globalAlpha = heavy ? 1 : .75; context.fillStyle = heavy ? "#ffffff" : colors[move.kind];
        const x = across(left, right, share), y = between(from, to, share), side = heavy ? 4 : 2.4;
        context.fillRect(x - side / 2, y - side / 2, side, side);
      }
      context.globalAlpha = 1; context.globalCompositeOperation = "source-over";

      targets.forEach((name, index) => {
        const y = targetY(index), mark = glow.current.targets[index], age = mark ? now - mark.at : Infinity;
        const kind = kinds[state.worst[index] ?? 0], hits = state.hits[index] ?? 0;
        context.fillStyle = hits ? colors[kind] : grid; context.fillRect(right, y - 6, 5, 12);
        if (mark && age < 900 && !still) {
          const heavy = serious.has(mark.kind), x = mark.kind === "blocked" ? barrier : right + 2, spread = age / 900;
          context.strokeStyle = colors[mark.kind]; context.globalAlpha = (1 - spread) * (heavy ? 1 : .35);
          context.lineWidth = heavy ? 2 : 1;
          for (const reach of mark.kind === "impact" ? [90, 58, 30] : heavy ? [34, 18] : [10]) {
            context.beginPath(); context.arc(x, y, 3 + reach * Math.sqrt(spread), 0, 2 * Math.PI); context.stroke();
          }
          context.globalAlpha = 1;
        }
        context.fillStyle = kind === "impact" && hits ? colors.impact : hits ? style.color : label;
        const total = hits ? hits.toLocaleString() : "";
        context.textAlign = "right"; if (!narrow) context.fillText(total, width - 6, y);
        context.textAlign = "left";
        text(name, right + 14, y, width - right - 14 - (narrow ? 0 : context.measureText(total).width + 16));
        if (mark?.text && serious.has(mark.kind) && age < 1600 && !narrow) {
          const measured = context.measureText(mark.text).width, end = (mark.kind === "blocked" ? barrier : right) - 14;
          context.globalAlpha = Math.min(1, (1600 - age) / 400);
          context.fillStyle = ground; context.fillRect(end - measured - 14, y - 10, measured + 14, 20);
          context.fillStyle = colors[mark.kind]; context.fillRect(end - measured - 14, y - 10, 2, 20);
          context.fillStyle = style.color; context.fillText(mark.text, end - measured - 6, y); context.globalAlpha = 1;
        }
      });

      if (alarm) {
        context.setTransform(ratio, 0, 0, ratio, 0, 0);
        const depth = Math.min(120, height / 3);
        for (const [x0, y0, x1, y1] of [[0, 0, 0, depth], [0, height, 0, height - depth], [0, 0, depth, 0], [width, 0, width - depth, 0]]) {
          const shade = context.createLinearGradient(x0, y0, x1, y1);
          shade.addColorStop(0, `${colors.impact}99`); shade.addColorStop(1, `${colors.impact}00`);
          context.globalAlpha = alarm * .7; context.fillStyle = shade; context.fillRect(0, 0, width, height);
        }
        context.globalAlpha = 1;
      }
      const glowing = glow.current.targets.some((mark) => mark && now - mark.at < 1600);
      return flights.current.length > 0 || glowing || alarm > 0;
    }

    const loop = (now: number) => { frame = draw(now) ? requestAnimationFrame(loop) : 0; };
    wake.current = () => { if (!frame) frame = requestAnimationFrame(loop); };
    wake.current();
    const sized = new ResizeObserver(() => wake.current());
    sized.observe(element);
    void document.fonts.ready.then(() => wake.current());
    return () => { cancelAnimationFrame(frame); sized.disconnect(); wake.current = () => {}; };
  }, [scene, wall]);

  const recent = count - reached(scene.moves, position - 1000);
  const latest = scene.moves[count - 1];
  return <div className="stage">
    <div className="stage-status">
      {lane && <strong>実験 {lane}</strong>}
      <span className="rate"><strong>{recent}</strong> 件/秒</span>
      <span className={`stage-latest kind-${latest?.kind ?? "browse"}`}>{latest ? <><i aria-hidden="true" />{latest.request}</> : "まだリクエストは届いていません"}</span>
    </div>
    <div className="stage-view">
      <canvas ref={canvas} role="img" aria-label={`攻撃元から標的へ届いたリクエスト ${count.toLocaleString()} 件の動き`} />
      {banner && <div key={banner.id} className={`stage-banner kind-${banner.kind}`} aria-hidden="true">
        <strong>{banner.title}</strong><span>{[banner.move.text, banner.move.request].filter(Boolean).join("　")}</span></div>}
    </div>
    <dl className="tally">{[...kinds].reverse().map((kind) => {
      const total = scene.totals[rank(kind)][count];
      return <div key={kind} className={`kind-${kind}${total ? "" : " zero"}`}><dt><i aria-hidden="true" />{activityLabels[kind]}</dt><dd>{total.toLocaleString()}</dd></div>;
    })}</dl>
  </div>;
}

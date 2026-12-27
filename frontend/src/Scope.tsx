import { useEffect, useRef, useState } from "react";
import type { PointerEvent, RefObject } from "react";
import { activityLabels, clock } from "./ui";

export interface Arrival { at: number; kind: string }
export interface Activity { start: string; end: string; bin_seconds: number; starts: string[]; lanes: Record<string, number[]> }
/** From the bottom of a column to its top, so that the most serious kind ends the column. */
export const kinds = ["normal", "browse", "explore", "attack", "credential", "blocked", "impact"];

const span = 60_000;
const slot = 500;
const block = 4; // 3 px of colour and a gap of 1 px.
const footer = 18;
const steps = [1, 2, 5, 10, 20, 50, 100, 200, 500, 1000, 2000, 5000];

interface Column { left: number; width: number; time: string; counts: Record<string, number> }

function liveColumns(arrivals: Arrival[], now: number, width: number): Column[] {
  const slots = new Map<number, Record<string, number>>();
  for (const { at, kind } of arrivals) {
    if (at > now || at < now - span - slot) continue;
    const start = Math.floor(at / slot) * slot;
    const counts = slots.get(start) ?? {};
    counts[kind] = (counts[kind] ?? 0) + 1;
    slots.set(start, counts);
  }
  const scale = width / span;
  return [...slots].map(([start, counts]) => ({ left: width - (now - start) * scale, width: slot * scale - 1,
    time: clock(new Date(start).toISOString()), counts }));
}

function savedColumns(activity: Activity, width: number): Column[] {
  const pitch = width / activity.starts.length;
  return activity.starts.map((start, index) => ({ left: index * pitch, width: Math.max(1, Math.min(pitch - 2, 28)), time: clock(start),
    counts: Object.fromEntries(Object.entries(activity.lanes).map(([kind, counts]) => [kind, counts[index]])) }));
}

/** One block is one request. Live, the last minute moves left; a saved experiment is shown from its start to its end. */
export function Scope({ arrivals, live, activity, playhead }: {
  arrivals: RefObject<Arrival[]>; live: boolean; activity?: Activity | null; playhead?: number;
}) {
  const canvas = useRef<HTMLCanvasElement>(null);
  const columns = useRef<Column[]>([]);
  const pointer = useRef<number>(undefined);
  const [unit, setUnit] = useState(1);
  const [reading, setReading] = useState("");

  function read() {
    const x = pointer.current;
    const found = x === undefined ? undefined : columns.current.find((column) => x >= column.left && x <= column.left + column.width + 2);
    setReading(found ? `${found.time}　${[...kinds].reverse().filter((kind) => found.counts[kind])
      .map((kind) => `${activityLabels[kind]} ${found.counts[kind]}`).join("・") || "リクエストなし"}` : "");
  }

  useEffect(() => {
    const element = canvas.current!;
    const context = element.getContext("2d")!;
    const style = getComputedStyle(element);
    const color = (name: string) => style.getPropertyValue(`--k-${name}`).trim();
    const colors = Object.fromEntries(kinds.map((kind) => [kind, color(kind)]));
    const [ground, grid, label] = ["ground", "grid", "label"].map(color);

    function draw() {
      const { width, height } = element.getBoundingClientRect();
      const ratio = devicePixelRatio;
      if (element.width !== Math.round(width * ratio) || element.height !== Math.round(height * ratio)) {
        element.width = Math.round(width * ratio); element.height = Math.round(height * ratio);
      }
      context.setTransform(ratio, 0, 0, ratio, 0, 0);
      context.fillStyle = ground; context.fillRect(0, 0, width, height);
      const base = height - footer, rows = Math.floor(base / block);
      const drawn = columns.current = live ? liveColumns(arrivals.current, Date.now(), width) : activity ? savedColumns(activity, width) : [];
      const most = Math.max(1, ...drawn.map((column) => Object.values(column.counts).reduce((sum, value) => sum + value, 0)));
      const each = steps.find((step) => most / step <= rows - 2) ?? Math.ceil(most / (rows - 2));
      setUnit(each);

      context.font = `11px ${style.fontFamily}`; context.textBaseline = "bottom";
      const marks = live ? [60, 50, 40, 30, 20, 10, 0].map((second) => [1 - second / 60, second ? `-${second} 秒` : "現在"] as const)
        : activity ? [0, .25, .5, .75, 1].map((share) => [share, clock(new Date(
          Date.parse(activity.start) + share * activity.starts.length * activity.bin_seconds * 1000).toISOString())] as const) : [];
      for (const [share, text] of marks) {
        const x = Math.min(width - 1, Math.round(share * width));
        context.fillStyle = grid; context.fillRect(x, 0, 1, base);
        context.fillStyle = label; context.textAlign = share === 0 ? "left" : share === 1 ? "right" : "center";
        if (width > 520 || share === 0 || share === 1 || share === .5) context.fillText(text, x, height);
      }
      for (const column of drawn) {
        let total = 0, level = 0;
        for (const kind of kinds) {
          const count = column.counts[kind];
          if (!count) continue;
          total += count;
          const top = Math.max(level + 1, Math.round(total / each)); // Every kind that occurred gets a block.
          context.fillStyle = colors[kind];
          context.fillRect(column.left, base - top * block, column.width, (top - level) * block);
          level = top;
        }
        if (column.counts.impact) { // A line that is seen even when one block of many is red.
          context.globalAlpha = .45; context.fillRect(column.left + column.width / 2, 0, 1, base - level * block); context.globalAlpha = 1;
        }
      }
      context.fillStyle = ground;
      for (let row = 1; row <= rows; row++) context.fillRect(0, base - row * block, width, 1);
      context.fillStyle = grid; context.fillRect(0, base, width, 1);
      if (live) { context.fillStyle = color("head"); context.fillRect(width - 1, 0, 1, base); }
    }

    let frame = 0, last = 0, timer = 0;
    const still = matchMedia("(prefers-reduced-motion: reduce)").matches;
    const loop = (time: number) => {
      if (time - last > 33) { last = time; draw(); }
      frame = requestAnimationFrame(loop);
    };
    draw();
    if (live && still) timer = window.setInterval(draw, 1000);
    else if (live) frame = requestAnimationFrame(loop);
    const sized = new ResizeObserver(draw);
    sized.observe(element);
    return () => { cancelAnimationFrame(frame); clearInterval(timer); sized.disconnect(); };
  }, [arrivals, live, activity]);

  const point = (event: PointerEvent<HTMLCanvasElement>) => { pointer.current = event.nativeEvent.offsetX; read(); };
  return <div className="scope">
    <div className="scope-note"><span>{live ? "直近 60 秒" : "実験全体"} · 1 ブロック = {unit.toLocaleString()} 件</span><span>{reading}</span></div>
    <div className="scope-view"><canvas ref={canvas} role="img" aria-label={live ? "直近 60 秒に届いたリクエストの種類別の件数" : "実験全体のリクエストの種類別の件数"}
      onPointerMove={point} onPointerDown={point} onPointerLeave={() => { pointer.current = undefined; setReading(""); }} />
      {playhead !== undefined && <i className="playhead" style={{ left: `${playhead * 100}%` }} />}</div>
  </div>;
}

import { useState } from "react";
import type { CSSProperties, FocusEvent, PointerEvent, ReactNode } from "react";

interface Tip { x: number; y: number; value: string; label: string }

/** Shows the value of the mark under the pointer or the keyboard focus. */
function Plot({ label, children }: { label: string; children: (mark: (value: string, name: string) => object) => ReactNode }) {
  const [tip, setTip] = useState<Tip>();
  const mark = (value: string, name: string) => {
    const show = (event: PointerEvent<HTMLElement> | FocusEvent<HTMLElement>) => {
      const box = event.currentTarget.getBoundingClientRect();
      setTip({ x: Math.min(innerWidth - 120, Math.max(120, box.left + box.width / 2)), y: box.top, value, label: name });
    };
    return { tabIndex: 0, role: "img", "aria-label": `${name} ${value}`,
      onPointerEnter: show, onFocus: show, onPointerLeave: () => setTip(undefined), onBlur: () => setTip(undefined) };
  };
  return <div className="plot" role="group" aria-label={label} onScroll={() => setTip(undefined)}>{children(mark)}
    {tip && <div className="plot-tip" role="presentation" style={{ left: tip.x, top: tip.y }}><strong>{tip.value}</strong><span>{tip.label}</span></div>}
  </div>;
}

const css = (values: Record<string, string | number>) => values as CSSProperties;

export function Columns({ label, unit, items }: { label: string; unit: string; items: Array<{ name: string; value: number }> }) {
  const top = Math.max(1, ...items.map((item) => item.value));
  return <Plot label={label}>{(mark) => <div className="columns-plot">
    {items.map((item) => <div className="column-slot" key={item.name} {...mark(`${item.value.toLocaleString()} ${unit}`, item.name)}>
      <span className="column-value">{item.value === top && item.value > 0 ? item.value.toLocaleString() : ""}</span>
      <i style={css({ height: `${(item.value / top) * 9}rem` })} /><small>{item.name}</small>
    </div>)}
  </div>}</Plot>;
}

/** Counts per kind over time. Only cells with a value take the focus, and each opens the records behind it. */
export function Lanes({ label, unit, starts, lanes, open, pick }: {
  label: string; unit: string; starts: string[]; lanes: Array<{ id: string; name: string; counts: number[] }>;
  open?: (index: number) => string; pick?: (index: number) => void;
}) {
  const top = Math.max(1, ...lanes.flatMap((lane) => lane.counts));
  return <Plot label={label}>{(mark) => <div className="lanes" style={css({ "--n": starts.length })}>
    {lanes.map((lane) => [<span className="lane-name" key={lane.id}>{lane.name}</span>, ...lane.counts.map((count, index) => {
      if (!count) return <i key={`${lane.id} ${index}`} />;
      const props = { ...mark(`${count.toLocaleString()} ${unit}`, `${starts[index]} ${lane.name}`), role: undefined,
        className: "lane-cell", style: css({ "--share": `${Math.round(30 + 70 * count / top)}%` }) };
      return open ? <a key={`${lane.id} ${index}`} href={open(index)} {...props} />
        : <button type="button" key={`${lane.id} ${index}`} onClick={() => pick?.(index)} {...props} />;
    })])}
    <span /><span className="lane-axis"><small>{starts[0]}</small><small>{starts[Math.floor(starts.length / 2)]}</small><small>{starts[starts.length - 1]}</small></span>
  </div>}</Plot>;
}

/** Rows are origins, columns are destinations. Every row is scaled 0–100%. */
export function Heatmap({ label, names, title, value, count }: {
  title: (name: string) => string;
  label: string; names: string[]; value: (from: string, to: string) => number; count: (from: string, to: string) => number;
}) {
  return <Plot label={label}>{(mark) => <div className="heatmap" style={css({ "--n": names.length })}>
    <span className="heatmap-corner">元 ＼ 先</span>
    {names.map((name, index) => <span className="heatmap-top" key={name} title={title(name)}>{index + 1}</span>)}
    {names.map((from, row) => [<span className="heatmap-side" key={from} title={title(from)}>{row + 1}. {title(from)}</span>,
      ...names.map((to) => <i key={`${from} ${to}`} style={css({ "--share": `${Math.round(value(from, to) * 100)}%` })}
        {...mark(`${(value(from, to) * 100).toFixed(0)}%（${count(from, to)} 回）`, `${title(from)} → ${title(to)}`)} />)])}
  </div>}</Plot>;
}

export function Scatter({ label, points }: {
  label: string; points: Array<{ id: string; name: string; group: string; hollow: boolean; x: number; y: number }>;
}) {
  const place = (values: number[], value: number) => {
    const low = Math.min(...values), span = Math.max(...values) - low;
    return span ? ((value - low) / span) * 100 : 50;
  };
  const xs = points.map((point) => point.x), ys = points.map((point) => point.y);
  return <Plot label={label}>{(mark) => <div className="scatter"><div>
    {points.map((point) => <span key={point.id} className={point.hollow ? "hollow" : undefined}
      style={css({ left: `${place(xs, point.x)}%`, bottom: `${place(ys, point.y)}%` })} {...mark(point.group, point.name)}><i /></span>)}
  </div></div>}</Plot>;
}

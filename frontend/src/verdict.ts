import type { Verdict } from "./Transaction";
import { inputLabels, labelled, pathLabels, techniqueLabels } from "./ui";

export const shortLabels: Record<string, string> = {
  browse: "閲覧", explore: "探索", attack: "攻撃", credential: "偽認証", blocked: "遮断", impact: "影響", normal: "通常", exercise: "固定入力",
};

/** The kind that decides the colour of a request. */
export function kindOf(verdict?: Verdict | null) {
  const kind = verdict?.activity ?? "browse";
  return kind === "exercise" ? "normal" : kind;
}

/** Percent-encoding undone, because a payload is hard to recognise in it. The detail panel shows the request as it was sent. */
export function readable(uri: string) {
  let text = uri;
  try { text = decodeURIComponent(uri); } catch { /* Not UTF-8: shown as sent. */ }
  return text.replace(/[\u0000-\u001f\u007f-\u009f\u200e\u200f\u202a-\u202e\u2066-\u2069]/g, "�");
}

export function reason(verdict?: Verdict | null, place?: string | null) {
  if (!verdict) return "";
  const text = verdict.technique ? labelled(verdict.technique, techniqueLabels)
    : verdict.inputs.length ? verdict.inputs.map((name) => labelled(name, inputLabels)).join("、")
      : verdict.activity === "explore" && place ? labelled(place, pathLabels) : "";
  return [text, verdict.decoy && verdict.activity !== "credential" && "おとりが応答"].filter(Boolean).join(" · ");
}

export type State = "DRAFT" | "PREPARING" | "RUNNING" | "DRAINING" | "SEALED" | "INCOMPLETE";

export interface Quality {
  admitted?: number;
  saved?: number;
  pending?: number;
  with_upstream?: number;
  reason?: string;
  packet_capture?: { state: string; reason?: string; index_state?: string; frames?: number };
}

export interface Session {
  id: string;
  parent_id: string | null;
  state: State;
  created_at: string;
  started_at: string | null;
  ended_at: string | null;
  seed: number;
  quality: Quality;
  configuration?: { demo?: boolean };
}

const timeFormatter = new Intl.DateTimeFormat("ja-JP", {
  dateStyle: "medium", timeStyle: "medium", timeZone: "Asia/Tokyo",
});

export function timestamp(value: string | null): string {
  return value ? timeFormatter.format(new Date(value)) : "—";
}

export function active(session: Session): boolean {
  return ["PREPARING", "RUNNING", "DRAINING"].includes(session.state);
}

export function final(session: Session): boolean {
  return session.state === "SEALED" || session.state === "INCOMPLETE";
}

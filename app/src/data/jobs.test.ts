import { describe, expect, it } from "vitest";
import { estimate, imagePreset, isOpen, missingTools, presetLabel, statusOf, taskLabel, TASKS, type JobView } from "./jobs";

const job = (extra: Partial<JobView> = {}): JobView => ({
  id: "a:1",
  requester: "a",
  worker: "b",
  preset: "zip",
  task: "archive",
  inputId: "a:0",
  inputName: "Project",
  submittedMs: 0,
  state: "open",
  reason: null,
  outputId: null,
  phase: "running",
  permille: 100,
  askingHere: false,
  ...extra,
});

describe("jobs", () => {
  it("spells image presets as the daemon does", () => {
    expect(imagePreset("jpeg", "1920")).toBe("jpeg:1920");
    expect(imagePreset("webp", "0")).toBe("webp");
  });

  it("names presets and job types in words", () => {
    expect(presetLabel("zip")).toBe("ZIP");
    expect(presetLabel("jpeg:1920")).toBe("JPEG, long edge 1920");
    expect(presetLabel("png")).toBe("PNG");
    expect(taskLabel("transcribe")).toBe("Transcription");
    expect(TASKS.map((t) => t.task)).toEqual(["archive", "images", "video", "transcribe"]);
    expect(presetLabel("mp4:1080p")).toBe("MP4, 1080p");
    expect(presetLabel("srt")).toBe("subtitles (SRT)");
    expect(missingTools("transcribe", [{ tool: "ffmpeg" }])).toEqual(["whisper"]);
    expect(missingTools("archive", [])).toEqual([]);
  });

  it("takes progress from events while a job is open, and the list once it ends", () => {
    const live = { "a:1": { id: "a:1", phase: "running" as const, permille: 640 } };
    expect(statusOf(job(), live)).toEqual({ phase: "running", permille: 640 });
    expect(statusOf(job({ state: "done", phase: null, permille: null }), live)).toEqual({ phase: null, permille: null });
    expect(statusOf(job(), {})).toEqual({ phase: "running", permille: 100 });
    expect(isOpen(job({ state: "cancelling" }))).toBe(true);
    expect(isOpen(job({ state: "refused" }))).toBe(false);
  });

  it("words estimates plainly", () => {
    expect(estimate(400)).toBe("about 1 s");
    expect(estimate(42_000)).toBe("about 42 s");
    expect(estimate(3 * 60_000)).toBe("about 3 min");
    expect(estimate(3 * 3_600_000)).toBe("about 3 h");
  });
});

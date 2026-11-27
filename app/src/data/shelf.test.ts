import { beforeEach, describe, expect, it } from "vitest";
import { haveOf, useShelf, type ShelfItem } from "./shelf";

const item = (have: number, transfer: ShelfItem["transfer"] = null): ShelfItem => ({
  id: "a:1",
  author: "a",
  kind: "file",
  name: "big.bin",
  size: 1000,
  root: "r1",
  preview: null,
  addedMs: 0,
  pinned: false,
  expiresMs: null,
  have,
  transfer,
  reason: null,
  saved: false,
});

describe("the shelf store", () => {
  beforeEach(() => useShelf.setState({ items: [], progress: {}, adding: [], dragging: false }));

  it("takes the freshest of the list and progress events", () => {
    const i = item(100, "fetching");
    expect(haveOf(i, {}).have).toBe(100);
    useShelf.getState().onProgress("r1", 400, 1000, "fetching", null);
    expect(haveOf(i, useShelf.getState().progress)).toMatchObject({ have: 400, state: "fetching" });
    // An older event never moves progress backwards.
    expect(haveOf(item(600), useShelf.getState().progress).have).toBe(600);
  });

  it("reports a stopped transfer with its reason", () => {
    useShelf.getState().onProgress("r1", 300, 1000, "failed", "this device is low on disk space");
    expect(haveOf(item(0, "fetching"), useShelf.getState().progress)).toMatchObject({ state: "failed", reason: "this device is low on disk space" });
  });

  it("follows files dropped on the window by name", () => {
    const s = () => useShelf.getState();
    s().onDrop({ state: "adding", name: "plan.pdf" });
    s().onDrop({ state: "adding", name: "photos" });
    expect(s().adding.map((a) => a.name)).toEqual(["plan.pdf", "photos"]);
    s().onDrop({ state: "added", name: "plan.pdf", id: "a:2" });
    s().onDrop({ state: "failed", name: "photos", reason: "the shelf store is full" });
    expect(s().adding).toEqual([{ name: "photos", state: "failed", reason: "the shelf store is full" }]);
    s().dismiss("photos");
    expect(s().adding).toEqual([]);
    s().onDrop({ state: "leave" });
    expect(s().dragging).toBe(false);
  });
});

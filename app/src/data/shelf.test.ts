import { beforeEach, describe, expect, it } from "vitest";
import { haveOf, imageType, isText, useShelf, type ShelfItem } from "./shelf";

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

describe("previews", () => {
  const bytes = (s: string | number[]) => (typeof s === "string" ? new TextEncoder().encode(s) : new Uint8Array(s));
  it("trust the bytes, not the name", () => {
    expect(imageType(bytes([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0]))).toBe("image/png");
    expect(imageType(bytes([0xff, 0xd8, 0xff, 0xe0]))).toBe("image/jpeg");
    expect(imageType(bytes("GIF89a"))).toBe("image/gif");
    expect(imageType(bytes("RIFF\0\0\0\0WEBPVP8 "))).toBe("image/webp");
    expect(imageType(bytes('<svg xmlns="http://www.w3.org/2000/svg"><script>'))).toBeNull();
    expect(imageType(bytes("BM"))).toBeNull();
  });
  it("show text only when it is text", () => {
    expect(isText(bytes("<svg><script>alert(1)</script></svg>"))).toBe(true);
    expect(isText(bytes("café"))).toBe(true);
    expect(isText(bytes("é").subarray(0, 1))).toBe(true);
    expect(isText(bytes([0x4d, 0x5a, 0x90, 0, 3]))).toBe(false);
    expect(isText(bytes([0xff, 0xfe, 0xfd, 0xfc, 0xfb, 0x20]))).toBe(false);
  });
});

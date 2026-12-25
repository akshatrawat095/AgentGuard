import { createHash } from "node:crypto";
import { get, put, BlobPreconditionFailedError } from "@vercel/blob";
import { record, summary, valid } from "../usage.js";

const key = "usage/monthly-v1.json";
const options = { access: "private", addRandomSuffix: false, contentType: "application/json" };

export default async function handler(req, res) {
  res.setHeader("Cache-Control", "no-store");
  const month = new Date().toISOString().slice(0, 7);
  if (!["GET", "POST"].includes(req.method)) return res.status(405).end();
  let digest;
  if (req.method === "POST") {
    if (!/^application\/json(?:;|$)/i.test(req.headers["content-type"] || "") ||
        Number(req.headers["content-length"]) > 128 || !valid(req.body, month)) {
      return res.status(400).end();
    }
    digest = createHash("sha256").update(month + req.body.id).digest("hex");
  }
  for (let attempt = 0; attempt < 5; attempt++) {
    const current = await get(key, { access: "private", useCache: false });
    if (current && current.statusCode !== 200) return res.status(503).end();
    const state = current ? await new Response(current.stream).json() : { month, ids: [], totals: {} };
    if (!digest) return res.json(summary(state, month));
    if (state.month > month || state.ids.length >= 100000 && state.month === month) {
      return res.status(503).end();
    }
    if (!record(state, month, digest)) return res.status(204).end();
    try {
      await put(key, JSON.stringify(state), {
        ...options, ...(current ? { ifMatch: current.blob.etag } : { allowOverwrite: false })
      });
      return res.status(204).end();
    } catch (error) {
      if (current && !(error instanceof BlobPreconditionFailedError)) throw error;
    }
  }
  return res.status(503).end();
}

// Pure helpers for the per-run approval card. No network.
import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";

const here = path.dirname(fileURLToPath(import.meta.url));
const src = fs.readFileSync(path.join(here, "..", "app.js"), "utf8");

function extractFunction(name) {
  const re = new RegExp("function\\s+" + name + "\\s*\\(");
  const m = re.exec(src);
  if (!m) throw new Error("missing " + name);
  let i = src.indexOf("{", m.index);
  let depth = 0;
  let quote = "";
  let escape = false;
  for (let j = i; j < src.length; j++) {
    const c = src[j];
    if (quote) {
      if (escape) { escape = false; continue; }
      if (c === "\\") { escape = true; continue; }
      if (c === quote) quote = "";
      continue;
    }
    if (c === "'" || c === '"' || c === "`") { quote = c; continue; }
    if (c === "{") depth++;
    else if (c === "}") {
      depth--;
      if (depth === 0) return src.slice(m.index, j + 1);
    }
  }
  throw new Error("unclosed " + name);
}

const names = ["approvalBatchKey", "groupApprovalBatches", "approveAllCovers", "approveAllIds", "keepQueueCard", "batchResultCopy"];
const factory = new Function(names.map(extractFunction).join("\n") + `
  return { approvalBatchKey, groupApprovalBatches, approveAllCovers, approveAllIds, keepQueueCard, batchResultCopy };
`);
const api = factory();

function assert(cond, msg) {
  if (!cond) throw new Error(msg);
}

const same = [
  { id: "a", bot_id: "bot", run_id: "run", level: "low" },
  { id: "b", bot_id: "bot", run_id: "run", level: "critical" },
  { id: "c", bot_id: "bot", run_id: "run", level: "medium", git_reason: "config changed" },
];
const groups = api.groupApprovalBatches(same);
assert(groups.length === 1 && groups[0].key === "bot/run" && groups[0].items.length === 3, "one run one group");
const ids = api.approveAllIds(same);
assert(ids.length === 1 && ids[0] === "a", "approve-all drops critical and git_reason: " + ids.join(","));
assert(api.approveAllCovers(same[1]) === false, "critical covered");
assert(api.approveAllCovers(same[2]) === false, "git_reason covered");
assert(api.approveAllCovers({ id: "a", level: "low" }) === true, "normal covered");

const split = api.groupApprovalBatches([
  { id: "a", bot_id: "bot", run_id: "run" },
  { id: "b", bot_id: "other", run_id: "run" },
  { id: "c", bot_id: "bot", run_id: "" },
  { id: "d", bot_id: "bot", run_id: "" },
]);
assert(split.length === 4, "bots and empty runs stay apart: " + split.length);
assert(split[2].key === "bot/item/c" && split[3].key === "bot/item/d", "empty run keys");
assert(api.approvalBatchKey({ id: "z", bot_id: "bot", run_id: "nope", batch_id: "given" }) === "given", "batch_id wins");
assert(api.approveAllIds(null).length === 0, "nil ids");

assert(api.keepQueueCard({ id: "a", run_status: "waiting" }) === true, "waiting card stays");
assert(api.keepQueueCard({ id: "a", run_status: "running" }) === true, "running card stays");
assert(api.keepQueueCard({ id: "a" }) === true, "missing status stays");
assert(api.keepQueueCard({ id: "a", run_status: "error" }) === false, "error card clears");
assert(api.keepQueueCard({ id: "a", run_status: "cancelled" }) === false, "cancelled card clears");
assert(api.keepQueueCard(null) === false, "nil card");
const refused = api.batchResultCopy("approve", 0, 3, "Ada");
assert(refused === "Could not run these requests.", "refused copy " + refused);
assert(refused.indexOf("Approved") < 0, "refused copy says approved");
assert(api.batchResultCopy("approve", 3, 0, "Ada") === "Approved 3 requests.", "kept approve copy");
assert(api.batchResultCopy("approve", 2, 1, "Ada") === "2 done, 1 already answered.", "partial copy");

if (!src.includes("function renderRunBatchCard(") || !src.includes("approveAllIds(items)") || !src.includes('postBatch("deny"')) {
  throw new Error("batch card is not wired");
}
if (!src.includes(".filter(keepQueueCard)")) {
  throw new Error("dead run cards are still drawn");
}
console.log("queued ask card helpers ok");

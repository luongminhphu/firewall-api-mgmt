/* Trang Đồng bộ group (chỉ Quản trị viên): xem trước chênh lệch giữa các firewall, rồi áp dụng (chỉ thêm, không xoá). */
import { api, errorBox, runJob } from "../api.js";
import { confirmAction } from "../components/modal.js";
import { progressBox, setBusy } from "../components/progress.js";
import { resultChip } from "../components/badge.js";
import { toast } from "../components/toast.js";
import { state } from "../store.js";
import { $, $$, esc } from "../util.js";

let preview = null; // job xem trước gần nhất (server giữ plan; client chỉ gửi preview_id)
const STATUS = {
  ok: ["chip--ok", "Đã đọc"], no_group: ["chip--warn", "Chưa có group"],
  bad_family: ["chip--warn", "Không phải IPv4"],
  not_tagged: ["chip--warn", "Chưa gắn nhãn [SRB-SYNC]"], error: ["chip--err", "Lỗi"],
};
const selectedIds = () => $$("#gs-fws input:checked").map((i) => Number(i.value));
const missingTotal = (r) => (r.results || []).reduce((n, f) => n + (f.missing?.length || 0), 0);

const WARN_ALLOW = "Group Cho phép: app thêm IP / Network / Range còn thiếu vào group, nghĩa là MỞ thêm truy cập trên firewall đích. Whitelist không áp dụng; IP nội bộ / safe-list vẫn bị bỏ qua.";
const KIND = { block: "Chặn", allow: "Cho phép" };
const warnAllow = (kind) => kind === "allow" ? `<div class="alert alert--warn">${esc(WARN_ALLOW)}</div>` : "";
let cfg = null; // {groups, default, fixed, custom} từ server

const kindOf = (g) => (cfg.kinds?.[g] === "allow" ? "allow" : "block");

function renderGroups() {
  const sel = $("#gs-group"), cur = sel.value;
  sel.innerHTML = cfg.groups.map((g) => `<option value="${esc(g)}">${esc(g)}</option>`).join("");
  sel.value = cfg.groups.includes(cur) ? cur : cfg.default;
  $("#gs-list").innerHTML = cfg.fixed.map((g) => `<span class="chip chip--ok"><span class="mono">${esc(g)}</span> · cố định</span>`).join(" ")
    + " " + cfg.custom.map((g) => { const k = kindOf(g); return `<span class="chip${k === "allow" ? " chip--warn" : ""}"><span class="mono">${esc(g)}</span> · ${KIND[k]}
      <button type="button" class="btn btn--ghost btn--sm" data-kind="${esc(g)}" aria-label="Đổi loại group ${esc(g)}">Đổi loại</button>
      <button type="button" class="btn btn--ghost btn--sm" data-del="${esc(g)}" aria-label="Xoá group ${esc(g)}">Xoá</button></span>`; }).join(" ");
}

async function saveGroups(custom, msg, kinds) {
  try {
    cfg = await api("/api/group-sync/groups", { method: "PUT", body: kinds ? { groups: custom, kinds } : { groups: custom } });
    renderGroups();
    toast(msg, "ok");
    return true;
  } catch (ex) {
    toast(ex.message, "err");
    return false;
  }
}

$("#gs-add").addEventListener("click", async () => {
  const name = $("#gs-new").value.trim();
  if (!name) return toast("Nhập tên group", "err");
  if (name.length > 50 || /[,\u0000-\u001f]/.test(name)) return toast("Tên group tối đa 50 ký tự, không chứa dấu phẩy", "err");
  const kind = $("#gs-kind").value === "allow" ? "allow" : "block";
  if (!await confirmAction({
    title: "Thêm group đồng bộ",
    html: `<p>Thêm <span class="mono">${esc(name)}</span> vào danh sách đồng bộ với loại <strong>${KIND[kind]}</strong>?</p>${warnAllow(kind)}`,
    ok: "Thêm group", danger: false,
  })) return;
  if (await saveGroups([...cfg.custom, name], `Đã thêm group ${name}`, { [name]: kind })) $("#gs-new").value = "";
});

$("#gs-list").addEventListener("click", async (e) => {
  const kn = e.target.closest("[data-kind]")?.dataset.kind;
  if (kn) {
    const to = kindOf(kn) === "allow" ? "block" : "allow";
    if (!await confirmAction({
      title: "Đổi loại group đồng bộ",
      html: `<p>Đổi <span class="mono">${esc(kn)}</span> từ <strong>${KIND[kindOf(kn)]}</strong> sang <strong>${KIND[to]}</strong>?</p>${warnAllow(to)}`,
      ok: "Đổi loại", danger: false,
    })) return;
    return void await saveGroups(cfg.custom, `Đã đổi group ${kn} sang loại ${KIND[to]}`, { [kn]: to });
  }
  const name = e.target.closest("[data-del]")?.dataset.del;
  if (!name || !await confirmAction({
    title: "Xoá group khỏi danh sách đồng bộ",
    html: `<p>Ngừng đồng bộ <span class="mono">${esc(name)}</span>? Group trên firewall không bị xoá.</p>`,
    ok: "Xoá khỏi danh sách",
  })) return;
  await saveGroups(cfg.custom.filter((g) => g !== name), `Đã xoá group ${name}`);
});

export async function loadGroupSync() {
  try {
    cfg = await api("/api/group-sync/groups");
    renderGroups();
  } catch (ex) {
    $("#gs-result").innerHTML = errorBox(ex);
  }
  const keep = new Set(selectedIds().map(String));
  const first = !$("#gs-fws input");
  $("#gs-fws").innerHTML = `<legend class="tiny muted">Firewall tham gia</legend>` + state.firewalls
    .filter((f) => f.enabled !== false)
    .map((f) => `<label class="check"><input type="checkbox" value="${f.id}"${first || keep.has(String(f.id)) ? " checked" : ""}> ${esc(f.name)}</label>`)
    .join(" ");
}

function renderPreview(r) {
  const warn = r.incomplete
    ? `<div class="alert alert--warn" role="alert">Có firewall lỗi, chưa có group hoặc chưa gắn nhãn [SRB-SYNC] nên không tham gia so khớp; phần hợp có thể chưa đầy đủ.</div>` : "";
  const rows = (r.results || []).map((f) => {
    const [cls, label] = STATUS[f.status] || ["", f.status];
    const src = r.sources || {};
    const miss = (f.missing || []).map((v) => `<li><span class="mono">${esc(v)}</span> <span class="muted tiny">← ${esc((src[v] || []).join(", "))}</span></li>`).join("");
    const held = (f.held || []).map((h) => `<li><span class="mono">${esc(h.value)}</span> <span class="muted tiny">${h.reason ? esc(h.reason) : `bỏ chặn bởi ${esc(h.actor || "?")} lúc ${esc(h.at || "?")}`}${h.firewall ? ` · trên ${esc(h.firewall)}` : ""}</span></li>`).join("");
    const skip = (f.skipped || []).map((s) => `<li><span class="mono">${esc(s.value)}</span> <span class="muted tiny">${esc(s.reason)}</span></li>`).join("");
    const det = f.status !== "ok" ? (f.error ? `<div class="result-row result-row--err">${esc(f.error)}</div>` : "") : !(miss || held || skip) ? "" : `<details>
        <summary>Chi tiết</summary>
        ${miss ? `<p class="tiny">Cần thêm</p><ul>${miss}</ul>` : ""}
        ${held ? `<p class="tiny">Giữ lại (đã bỏ chặn — không tự thêm lại)</p><ul>${held}</ul>` : ""}
        ${skip ? `<p class="tiny">Bỏ qua${f.skipped_total > f.skipped.length ? ` (hiện ${f.skipped.length}/${f.skipped_total})` : ""}</p><ul>${skip}</ul>` : ""}
      </details>`;
    // Số đếm đứng trước, chi tiết ở dòng riêng: màn hẹp vẫn thấy cột quan trọng
    const desc = f.description ? `<div class="muted tiny">${esc(f.description)}</div>` : "";
    return `<tr><td>${esc(f.firewall)}${desc}</td><td><span class="chip ${cls}">${label}</span></td>
      <td class="mono">${f.missing?.length ?? 0}</td><td class="mono">${f.held?.length ?? 0}</td>
      <td class="mono">${f.skipped_total ?? 0}</td><td class="mono">${f.members ?? "—"}</td></tr>${det ? `<tr><td colspan="6">${det}</td></tr>` : ""}`;
  }).join("");
  if (!r.plan_ok) return `<div class="card"><p class="error">Không tính được bản xem trước — hãy thử lại.</p></div>`;
  return `<div class="card"><p>Hợp <strong>${r.union_count}</strong> ${cfg?.fixed?.includes(r.group) ? "IP" : "mục"} trong <span class="mono">${esc(r.group)}</span> · loại ${esc(KIND[r.group_kind] || KIND.block)}.</p>${warnAllow(r.group_kind)}${warn}
    <div class="table-wrap"><table class="table"><thead><tr><th>Firewall</th><th>Trạng thái</th><th>Cần thêm</th><th>Giữ lại</th><th>Bỏ qua</th><th>Thành viên</th></tr></thead>
    <tbody>${rows}</tbody></table></div></div>`;
}

function renderApply(r) {
  const body = (r.results || []).map((f) => {
    const s = f.summary || {};
    const rows = (f.rows || []).map((x) => `<div class="result-row">${resultChip(x.result)} <span class="mono">${esc(x.value)}</span>
      <span class="result-row__msg">${esc(x.result === "added" && !["502", "503", "timeout"].includes(x.code) ? "Đã tạo object và thêm vào group" : x.message || "")}</span></div>`).join("");
    return `<div class="result-fw"><div class="result-fw__head"><span>${esc(f.firewall)}</span>
      ${f.ok ? '<span class="chip chip--ok">OK</span>' : '<span class="chip chip--err">Có lỗi</span>'}
      <span class="muted tiny">mới ${s.added || 0} · đã có ${s.existed || 0}${s.error ? ` · lỗi ${s.error}` : ""}</span></div>
      ${f.error ? `<div class="result-row result-row--err">${esc(f.error)}</div>` : ""}
      ${f.remaining > 0 ? `<div class="alert alert--warn">Còn ${f.remaining} IP chưa thêm — chạy lại Xem trước rồi Áp dụng.</div>` : ""}
      ${rows ? `<details class="result-rows"${f.ok ? "" : " open"}><summary>Chi tiết ${(f.rows || []).length} IP</summary>${rows}</details>` : ""}</div>`;
  }).join("");
  return `<div class="card"><h3>Kết quả áp dụng</h3>${body}</div>`;
}

$("#gs-preview").addEventListener("click", async () => {
  const ids = selectedIds();
  if (ids.length < 2) return toast("Chọn ít nhất 2 firewall để so khớp", "err");
  const b = $("#gs-preview"), box = $("#gs-result");
  preview = null;
  $("#gs-apply").disabled = true;
  setBusy(b, true, "Đang đọc group…");
  const names = ids.map((id) => state.firewalls.find((f) => f.id === id)?.name ?? String(id));
  box.innerHTML = progressBox({ total: ids.length, firewalls: ids.map((id, i) => ({ id, name: names[i] })), results: [] }, false, "Đang đọc group trên firewall");
  try {
    const r = await runJob("/api/group-sync/preview", { group: $("#gs-group").value, firewall_ids: ids },
      (job) => { if (job.status === "running") box.innerHTML = progressBox(job, false, "Đang đọc group trên firewall"); });
    preview = r;
    box.innerHTML = renderPreview(r);
    $("#gs-apply").disabled = missingTotal(r) === 0;
    if (missingTotal(r) === 0) toast("Các firewall đã khớp, không có gì cần thêm", "ok");
  } catch (ex) {
    box.innerHTML = errorBox(ex);
  } finally {
    setBusy(b, false);
  }
});

$("#gs-apply").addEventListener("click", async () => {
  if (!preview) return;
  const n = missingTotal(preview), fws = (preview.results || []).filter((f) => f.missing?.length).length;
  if (!await confirmAction({
    title: "Áp dụng đồng bộ group",
    html: `<p>Thêm <strong>${n}</strong> IP vào <span class="mono">${esc(preview.group)}</span> trên <strong>${fws}</strong> firewall. Không xoá thành viên nào.</p>`,
    ok: "Áp dụng", danger: false,
  })) return;
  const b = $("#gs-apply"), box = $("#gs-result"), prev = box.innerHTML;
  setBusy(b, true, "Đang áp dụng…");
  try {
    const r = await runJob("/api/group-sync/apply", { preview_id: preview.job_id },
      (job) => { if (job.status === "running") box.innerHTML = progressBox(job, false, "Đang thêm IP"); });
    box.innerHTML = renderApply(r);
    const ok = (r.results || []).filter((x) => x.ok).length;
    toast(`Đã áp dụng trên ${ok}/${(r.results || []).length} firewall`, ok === (r.results || []).length ? "ok" : "err");
    preview = null;
    b.disabled = true; // plan đã dùng; muốn đồng bộ tiếp phải xem trước lại
  } catch (ex) {
    box.innerHTML = errorBox(ex, ex.status === 409 ? "Bản xem trước không còn dùng được" : "Không áp dụng được")
      .replace("</div></div>", `<p class="alert__hint">Hãy bấm Xem trước lại.</p></div></div>`) + prev;
    b.disabled = false;
  } finally {
    if (b.getAttribute("aria-busy") === "true") setBusy(b, false);
  }
});

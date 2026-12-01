/* Trang License (chỉ đọc từ cloud của hãng + nhập tay): chip đếm theo trạng thái (bấm để lọc), bảng phân trang,
   đồng bộ ngay / thêm / sửa / xóa dòng nhập tay (quản trị viên). Cấu hình nguồn nằm ở Cài đặt › License. */
import { api } from "../api.js";
import { closeModal, confirmAction, openModal } from "../components/modal.js";
import { pageSlice, renderPager } from "../components/pagination.js";
import { setBusy } from "../components/progress.js";
import { tableMessage } from "../components/table.js";
import { toast } from "../components/toast.js";
import { can } from "../store.js";
import { $, applyFilterParams, esc, fmtTime } from "../util.js";

const ls = { status: "", page: 1, items: [], loaded: false, total: 0 };
const STATUS = [["expiring", "Sắp hết hạn", "warn"], ["expired", "Đã hết hạn", "err"], ["active", "Còn hạn", ""], ["perpetual", "Vĩnh viễn", ""]];
const CHIP = { active: "chip--ok", expiring: "chip--warn", expired: "chip--err", perpetual: "", unknown: "chip--warn" };
const LABEL = { active: "Còn hạn", expiring: "Sắp hết hạn", expired: "Đã hết hạn", perpetual: "Vĩnh viễn", unknown: "Không đọc được ngày" };
const SOURCE = { central: "Sophos Central", wgcloud: "WatchGuard Cloud", manual: "Nhập tay" };
const VENDOR = { sophos: "Sophos", watchguard: "WatchGuard" };
const VENDOR_SRC = { sophos: "Sophos Central", watchguard: "WatchGuard Cloud" };
const fmtDate = (iso) => (iso ? esc(iso.split("-").reverse().join("/")) : "—");
const daysText = (d) => (d == null ? "—" : d < 0 ? `Quá ${-d} ngày` : d === 0 ? "Hôm nay" : `${d} ngày`);
let searchTimer;

/** Dòng trạng thái đồng bộ từng nguồn (dùng chung với Cài đặt › License). `sources` lọc nguồn đang bật. */
export function syncStateHtml(state, sources) {
  const parts = Object.keys(VENDOR_SRC).filter((v) => !sources || sources[v]).map((v) => {
    const s = (state || {})[v] || {};
    const when = s.last_ok_at ? `đồng bộ lúc ${esc(fmtTime(s.last_ok_at))}, ${s.count ?? 0} license` : "chưa đồng bộ thành công";
    return `<span class="sync-item"><strong>${VENDOR_SRC[v]}</strong> <span class="muted tiny">${when}</span>
      ${s.last_error ? `<span class="chip chip--err">${esc(s.last_error)}</span>` : ""}
      ${s.warning ? `<span class="chip chip--warn">${esc(s.warning)}</span>` : ""}</span>`;
  });
  return parts.join("");
}

/** Kết quả POST /api/licenses/sync → thông báo. */
export function syncToast(r) {
  if (r.note) return toast(r.note, "");
  const st = Object.values(r.sources || {});
  const bad = st.filter((s) => s.last_error).length;
  toast(bad ? `Đồng bộ xong, ${bad} nguồn lỗi` : `Đã đồng bộ ${st.length} nguồn`, bad ? "err" : "ok");
}

function params() {
  const p = new URLSearchParams();
  if ($("#l-vendor").value) p.set("vendor", $("#l-vendor").value);
  if ($("#l-q").value.trim()) p.set("q", $("#l-q").value.trim());
  if (ls.status) p.set("status", ls.status);
  return p;
}

function renderCards(summary) {
  $("#l-cards").innerHTML = `<div class="vr-strip" role="group" aria-label="Lọc theo trạng thái">${STATUS.map(([k, label, tone]) => {
    const n = summary[k] ?? 0;
    return `<button type="button" class="chip-btn${n && tone ? ` chip-btn--${tone}` : ""}${ls.status === k ? " is-active" : ""}" data-status="${k}" aria-pressed="${ls.status === k}">${label} <b>${n}</b></button>`;
  }).join("")}</div>`;
}

function render() {
  const tb = $("#l-table tbody");
  const pg = pageSlice(ls.items, ls.page);
  ls.page = pg.page;
  const admin = can("admin");
  if (!ls.items.length) {
    const filtered = ls.status || $("#l-q").value.trim() || $("#l-vendor").value;
    tableMessage(tb, 9, "empty", filtered && ls.total ? "Không có license khớp bộ lọc." : "Chưa có license. Cấu hình Sophos Central / WatchGuard Cloud ở Cài đặt › License, hoặc thêm tay.");
    if (admin && !(filtered && ls.total))
      tb.querySelector("p").insertAdjacentHTML("beforeend", ` <a href="#settings" data-open-license>Mở Cài đặt</a>`);
  } else
    tb.innerHTML = pg.rows.map((x) => `<tr>
      <td>${esc(VENDOR[x.vendor] || x.vendor)}</td>
      <td><div>${esc(x.device_name || "—")}</div>${x.model ? `<div class="muted tiny">${esc(x.model)}</div>` : ""}</td>
      <td class="mono tiny">${esc(x.serial)}</td>
      <td><div>${esc(x.product)}</div>${x.license_type ? `<div class="muted tiny">${esc(x.license_type)}</div>` : ""}</td>
      <td class="nowrap mono">${fmtDate(x.end_date)}</td>
      <td class="nowrap">${daysText(x.days_left)}</td>
      <td><span class="chip ${CHIP[x.status] || ""}">${esc(LABEL[x.status] || x.status)}</span></td>
      <td class="tiny">${esc(SOURCE[x.source] || x.source)}</td>
      <td class="nowrap">${admin && x.source === "manual"
        ? `<button class="btn btn--sm" type="button" data-edit="${x.id}">Sửa</button> <button class="btn btn--sm btn--ghost" type="button" data-del="${x.id}">Xóa</button>` : ""}</td>
    </tr>`).join("");
  renderPager($("#l-pager"), { page: pg.page, pages: pg.pages, total: ls.items.length }, (p) => { ls.page = p; render(); });
}

export async function loadLicenses(p) {
  const admin = can("admin");
  $("#l-sync").hidden = !admin;
  $("#l-add").hidden = !admin;
  const st = p instanceof URLSearchParams ? p.get("status") : "";
  if (applyFilterParams(p, { q: "#l-q", vendor: "#l-vendor" }, ["#l-vendor", "#l-q"], p instanceof URLSearchParams && p.has("status"))) {
    ls.status = STATUS.some(([k]) => k === st) ? st : "";
    ls.page = 1;
  }
  const tb = $("#l-table tbody");
  if (!ls.loaded) tableMessage(tb, 9, "loading");
  try {
    const r = await api(`/api/licenses?${params()}`);
    ls.loaded = true;
    ls.items = r.items;
    $("#l-sync-status").innerHTML = syncStateHtml(r.state, r.sources);
    ls.total = r.items.length;
    if (!r.items.length && params().toString()) ls.total = (await api("/api/licenses")).items.length; // lọc ra rỗng: kiểm tra có license nào không
    renderCards(r.summary);
    render();
  } catch (ex) {
    tableMessage(tb, 9, "error", ex.message);
  }
}

const reload = () => { ls.page = 1; loadLicenses(); };
$("#l-vendor").addEventListener("change", reload);
$("#l-q").addEventListener("input", () => { clearTimeout(searchTimer); searchTimer = setTimeout(reload, 300); });
$("#l-cards").addEventListener("click", (e) => {
  const b = e.target.closest("[data-status]");
  if (!b) return;
  ls.status = ls.status === b.dataset.status ? "" : b.dataset.status; // bấm lại → bỏ lọc
  reload();
});
$("#l-table").addEventListener("click", (e) => {
  if (e.target.closest("[data-open-license]")) {
    e.preventDefault();
    $('#st-nav [data-st="license"]').click(); // chọn nhóm (nhớ lại cho lần sau) rồi mở tab Cài đặt
    location.hash = "settings";
    return;
  }
  const ed = e.target.closest("[data-edit]");
  if (ed) return form(ls.items.find((x) => x.id === Number(ed.dataset.edit)));
  const del = e.target.closest("[data-del]");
  if (del) remove(ls.items.find((x) => x.id === Number(del.dataset.del)));
});

$("#l-sync").addEventListener("click", async () => {
  const btn = $("#l-sync");
  setBusy(btn, true, "Đang đồng bộ…");
  try {
    const r = await api("/api/licenses/sync", { method: "POST" });
    syncToast(r);
    if (!r.note) await loadLicenses();
  } catch (ex) {
    toast(ex.message, "err");
  }
  setBusy(btn, false);
});

$("#l-add").addEventListener("click", () => form(null));

function form(x) {
  const v = x || { vendor: "sophos", serial: "", device_name: "", model: "", product: "", end_date: "", license_type: "", note: "" };
  openModal(x ? "Sửa license" : "Thêm license", `<form id="l-form" class="stack" novalidate>
    <label class="field"><span>Hãng</span><select id="lf-vendor" class="select">
      ${Object.entries(VENDOR).map(([k, n]) => `<option value="${k}"${v.vendor === k ? " selected" : ""}>${n}</option>`).join("")}</select></label>
    <div class="row row--2">
      <label class="field"><span>Serial *</span><input id="lf-serial" value="${esc(v.serial)}" required /></label>
      <label class="field"><span>Gói *</span><input id="lf-product" value="${esc(v.product)}" required /></label>
    </div>
    <div class="row row--2">
      <label class="field"><span>Thiết bị</span><input id="lf-device" value="${esc(v.device_name)}" /></label>
      <label class="field"><span>Model</span><input id="lf-model" value="${esc(v.model)}" /></label>
    </div>
    <div class="row row--2">
      <label class="field"><span>Ngày hết hạn *</span><input id="lf-end" type="date" value="${esc(v.end_date || "")}" required /></label>
      <label class="field"><span>Loại</span><input id="lf-type" value="${esc(v.license_type)}" placeholder="term / trial / …" /></label>
    </div>
    <label class="field"><span>Ghi chú</span><input id="lf-note" value="${esc(v.note)}" /></label>
    <p id="lf-msg" class="alert alert--error hidden" role="alert"></p>
    <div class="row row--tight"><button class="btn btn--primary" type="submit">${x ? "Lưu" : "Thêm"}</button>
      <button class="btn" type="button" data-close>Hủy</button></div></form>`);
  $("#l-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const body = { vendor: $("#lf-vendor").value, serial: $("#lf-serial").value, product: $("#lf-product").value,
      end_date: $("#lf-end").value, device_name: $("#lf-device").value, model: $("#lf-model").value,
      license_type: $("#lf-type").value, note: $("#lf-note").value };
    try {
      await api(x ? `/api/licenses/${x.id}` : "/api/licenses", { method: x ? "PUT" : "POST", body });
      closeModal();
      toast(x ? "Đã lưu license" : "Đã thêm license", "ok");
      loadLicenses();
    } catch (ex) {
      const m = $("#lf-msg");
      m.textContent = ex.message;
      m.classList.remove("hidden");
    }
  });
}

async function remove(x) {
  if (!x || !(await confirmAction({ title: "Xóa license?", ok: "Xóa",
    html: `<p>Xóa dòng nhập tay <strong>${esc(x.product)}</strong> (${esc(x.serial)}). Dòng lấy từ cloud không bị ảnh hưởng.</p>` }))) return;
  try {
    await api(`/api/licenses/${x.id}`, { method: "DELETE" });
    toast("Đã xóa license", "ok");
    loadLicenses();
  } catch (ex) {
    toast(ex.message, "err");
  }
}

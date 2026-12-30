/* Trang Cửa server room: trạng thái cửa, Mở / Đóng cửa (BioStar 2), nhật ký; form cấu hình nằm ở Cài đặt › Cửa server room.
   Thẻ cửa chỉ dựng một lần rồi cập nhật từng phần: làm mới định kỳ không làm mất chữ đang gõ, focus hay kết quả. */
import { api, API } from "../api.js";
import { confirmAction } from "../components/modal.js";
import { tableMessage } from "../components/table.js";
import { can, state } from "../store.js";
import { $, $$, esc, fmtTime } from "../util.js";

const REFRESH_MS = 30000; // mỗi lần GET /api/doors app đăng nhập BioStar một lần
const ACTION = { unlock: "Mở cửa", release: "Đóng cửa", "mark-closed": "Ghi nhận đã đóng tại chỗ", mark_closed: "Ghi nhận đã đóng tại chỗ", permission: "Đổi quyền", config: "Đổi cấu hình" };
const RESULT = {
  confirmed: ["ok", "Đã xác nhận"],
  sent: ["warn", "Đã gửi, CHƯA xác nhận. Đừng coi là thành công, hãy kiểm tra cửa"],
  unknown: ["warn", "Chưa rõ kết quả. Đừng coi là thành công, hãy kiểm tra cửa và nhật ký"],
  error: ["error", "Không thực hiện được"],
};
const CHIP = { ok: "ok", warn: "warn", error: "err" };

let owner = "";
let data = null;
let seq = 0;
let timer = 0;
let dirty = false; // form cấu hình có sửa chưa lưu

const card = (key) => $$("#dr-list [data-door]").find((el) => el.dataset.door === key);
const note = (el) => el.querySelector("textarea");

// ------------------------------------------------------------ thẻ cửa
function newCard(key, i) {
  const el = document.createElement("article");
  el.className = "card door";
  el.dataset.door = key;
  el.innerHTML = `<div class="door__info"><p class="tiny muted" data-f="site"></p><h2 data-f="name"></h2>
    <div data-f="status"></div></div>
    <div class="door__act"><label class="field"><span>Lý do ra vào * <span class="muted">(khi đóng cửa: ghi chú, không bắt buộc)</span></span>
      <textarea rows="3" minlength="5" maxlength="500" placeholder="Ví dụ: tên người vào, công ty, việc cần làm, số ticket"></textarea></label>
    <p class="tiny muted" data-f="count">0/500</p>
    <div class="row row--tight">
      <button type="button" class="btn btn--primary" data-act="unlock" aria-describedby="door-hint-${i}" disabled>Mở cửa</button>
      <button type="button" class="btn btn--danger" data-act="release" aria-describedby="door-hint-${i}" hidden>Đóng cửa</button>
      <button type="button" class="btn" data-act="mark-closed" aria-describedby="door-hint-${i}" hidden>Ghi nhận đã đóng tại chỗ</button>
    </div>
    <p class="tiny muted" id="door-hint-${i}" data-f="hint"></p>
    <div role="status" tabindex="-1" data-f="result"></div></div>`;
  return el;
}

function statusHtml(d) {
  const s = d.status;
  const chips = s
    ? [[s.unlocked === false ? "ok" : "warn", s.text],
       [s.opened === false ? "ok" : "warn", `Cánh cửa: ${s.opened === true ? "đang mở" : s.opened === false ? "đang khép" : "không rõ"}`],
       [s.connected ? "ok" : "err", s.connected ? "Thiết bị đang kết nối" : "Thiết bị mất kết nối"]]
    : [["warn", "Không đọc được trạng thái cửa"]];
  const h = d.held, l = d.last_open;
  return `<p class="door__chips">${chips.map(([c, t]) => `<span class="chip chip--${c}">${esc(t)}</span>`).join("")}</p>
    ${s?.warn ? `<p class="alert alert--warn"><strong>Cảnh báo:</strong> ${esc(s.warn)}</p>` : ""}
    ${h ? `<div class="alert alert--warn door__held"><strong>Đang mở từ ${esc(fmtTime(h.since))} bởi ${esc(h.actor_name || h.actor)}</strong>
      <p>Lý do: ${esc(h.note)}</p></div>` : ""}
    ${h ? "" : `<p class="tiny muted">${l
      ? `Lần mở gần nhất: ${esc(fmtTime(l.ts))}, ${esc(l.actor_name || l.actor)} (${esc(l.actor)}). Lý do: ${esc(l.note)}. Kết quả: ${esc(RESULT[l.result]?.[1].split(".")[0] || l.result)}`
      : "Chưa có lần mở nào qua app."}</p>`}`;
}

/** Trạng thái nút + dòng giải thích vì sao nút đang tắt. can_open / can_close chỉ là quyền. */
function syncButtons(el) {
  const d = data?.doors.find((x) => x.key === el.dataset.door);
  if (!d) return;
  const n = note(el).value.trim().length;
  const busy = el.dataset.busy === "1";
  const why = !data.can_open ? "Bạn chưa được cấp quyền mở cửa."
    : !data.configured ? "Chưa cấu hình BioStar."
    : !data.enabled ? "Chức năng mở cửa đang tắt."
    : d.held ? "Cửa đang được mở. Đóng cửa trước khi mở lại."
    : n < 5 ? "Nhập lý do ít nhất 5 ký tự để bật nút Mở cửa." : "";
  el.querySelector('[data-act="unlock"]').disabled = busy || !!why;
  const close = el.querySelector('[data-act="release"]');
  close.hidden = !data.can_close;
  close.disabled = busy || !data.configured;
  const mark = el.querySelector('[data-act="mark-closed"]');
  mark.hidden = !(data.can_mark && d.held);
  mark.disabled = busy || n < 5;
  note(el).disabled = !data.can_open && !data.can_close;
  note(el).readOnly = busy;
  el.querySelector('[data-f="hint"]').textContent = busy ? "Đang gửi lệnh…"
    : !mark.hidden && n < 5 ? `${why} Muốn ghi nhận đã đóng tại chỗ, nhập lý do ít nhất 5 ký tự.`.trim() : why;
  el.querySelector('[data-f="count"]').textContent = `${note(el).value.length}/500`;
}

function render() {
  const warns = [];
  if (!data.configured) warns.push("Chưa cấu hình kết nối BioStar hoặc chưa khai báo cửa (quản trị viên cấu hình ở Cài đặt › Cửa server room).");
  else if (!data.enabled) warns.push("Chức năng mở cửa đang tắt. Vẫn đóng được cửa đang mở.");
  if (data.error) warns.push(`BioStar: ${data.error}`);
  if (data.enabled && can("admin") && state.config?.shared_password_login) {
    warns.push("Đăng nhập bằng mật khẩu chung đang bật: ai biết mật khẩu này có thể tạo quản trị viên rồi tự cấp quyền mở cửa. Nên đặt SHARED_PASSWORD_LOGIN=false.");
  }
  if (!data.notify_ok) warns.push("Chưa bật email thông báo Infra nên không có ai được nhắc đóng cửa.");
  $("#dr-alerts").innerHTML = warns.map((w) => `<p class="alert alert--warn">${esc(w)}</p>`).join("");

  const list = $("#dr-list");
  $$("#dr-list [data-door]").forEach((el) => {
    if (!data.doors.some((d) => d.key === el.dataset.door)) el.remove();
  });
  list.querySelector(":scope > .empty, :scope > .skeleton")?.remove();
  data.doors.forEach((d, i) => {
    let el = card(d.key);
    if (!el) list.append((el = newCard(d.key, `${d.key}-${i}`)));
    el.querySelector('[data-f="site"]').textContent = d.site;
    el.querySelector('[data-f="name"]').textContent = d.name;
    el.querySelector('[data-f="status"]').innerHTML = statusHtml(d);
    syncButtons(el);
  });
  if (!data.doors.length) list.innerHTML = `<p class="empty">Chưa khai báo cửa nào.</p>`;

  const sel = $("#dr-door"), keep = sel.value;
  sel.innerHTML = `<option value="">Tất cả</option>` +
    data.doors.map((d) => `<option value="${esc(d.key)}">${esc(d.site)} / ${esc(d.name)}</option>`).join("");
  sel.value = keep;
}

async function refresh() {
  const mine = ++seq;
  try {
    const r = await api("/api/doors");
    if (mine !== seq) return;
    data = r;
    render();
  } catch (ex) {
    if (mine !== seq) return;
    if (ex.status === 403) {
      data = null;
      $("#dr-list").innerHTML = "";
    }
    $("#dr-list .skeleton")?.remove();
    $("#dr-alerts").innerHTML = `<p class="alert alert--error">${esc(ex.message)}${
      data ? " Trạng thái trên thẻ có thể đã cũ." : ""}</p>`;
  }
}

async function send(el, action) {
  const d = data.doors.find((x) => x.key === el.dataset.door);
  const text = note(el).value.trim();
  const unlock = action === "unlock";
  const mark = action === "mark-closed";
  const where = `<strong>${esc(d.site)} / ${esc(d.name)}</strong>`;
  const ok = await confirmAction({
    title: `${ACTION[action]}?`,
    ok: ACTION[action],
    html: mark
      ? `<p>${where}</p><p>App <strong>không gửi lệnh</strong> tới cửa, chỉ ghi vào nhật ký là cửa đã đóng. Chỉ dùng khi đã có người kiểm tra tại chỗ.</p><p>Lý do: ${esc(text)}</p>`
      : unlock
      ? `<p>${where}</p><p>Lý do: ${esc(text)}</p><p>Chốt sẽ mở cho tới khi có người bấm <strong>Đóng cửa</strong>.</p>`
      : `<p>${where}</p><p>Nhắc người tại chỗ <strong>khép cánh cửa</strong> trước khi đóng.</p>${text ? `<p>Ghi chú: ${esc(text)}</p>` : ""}`,
  });
  if (!ok || el.dataset.busy === "1") return;
  el.dataset.busy = "1";
  const out = el.querySelector('[data-f="result"]');
  const show = (kind, msg) => { out.className = `alert alert--${kind}`; out.textContent = msg; };
  show("info", mark ? "Đang ghi nhận…" : "Đang gửi lệnh…");
  syncButtons(el);
  try {
    const r = await api(`/api/doors/${encodeURIComponent(d.key)}/${action}`, { method: "POST", body: { note: text } });
    const [kind, label] = RESULT[r?.result] || RESULT.unknown;
    const logWarn = r && r.log_ok === false;
    show(logWarn && kind === "ok" ? "warn" : kind, `${ACTION[action]}: ${label}. ${r?.message || ""}${
      logWarn ? " CẢNH BÁO: không ghi được kết quả vào nhật ký, hãy báo quản trị viên." : ""}`);
    if (r?.result === "confirmed" || r?.result === "sent") note(el).value = "";
  } catch (ex) {
    if (!ex.status || ex.status >= 500) show("warn", `Chưa rõ kết quả, xem nhật ký bên dưới trước khi bấm lại. ${ex.message}`);
    else show("error", `${ACTION[action]}: ${ex.message}`);
  }
  delete el.dataset.busy;
  syncButtons(el);
  if (document.activeElement === document.body || el.contains(document.activeElement)) out.focus();
  refresh();
  loadEvents();
}

// ------------------------------------------------------------ nhật ký
function eventParams() {
  const p = new URLSearchParams();
  [["door", "#dr-door"], ["actor", "#dr-actor"], ["q", "#dr-q"], ["from", "#dr-from"], ["to", "#dr-to"]].forEach(([k, id]) => {
    const v = $(id).value.trim();
    if (v) p.set(k, v);
  });
  return p;
}

let eventSeq = 0;
async function loadEvents() {
  const mine = ++eventSeq;
  const tb = $("#dr-table tbody");
  const p = eventParams();
  $("#dr-export").href = `${API}/api/doors/events.csv?token=${encodeURIComponent(state.token)}&${p}`;
  try {
    const { events } = await api(`/api/doors/events?${p}`);
    if (mine !== eventSeq) return;
    if (!events.length) return tableMessage(tb, 6, "empty", "Không có dòng nhật ký nào khớp.");
    tb.innerHTML = events.map((e) => {
      const [kind, label] = RESULT[e.result] || ["", "—"];
      return `<tr><td class="nowrap">${esc(fmtTime(e.ts))}</td><td>${esc(ACTION[e.action] || e.action)}</td>
        <td>${e.door ? `${esc(e.site)} / ${esc(e.door)}` : "—"}</td>
        <td>${esc(e.actor_name || e.actor)}<div class="muted small">${esc(e.actor)}</div></td>
        <td class="door-log__note">${esc(e.note)}${e.message ? `<div class="muted small">${esc(e.message)}</div>` : ""}</td>
        <td>${kind ? `<span class="chip chip--${CHIP[kind]}">${esc(label.split(".")[0])}</span>` : label}</td></tr>`;
    }).join("");
  } catch (ex) {
    if (mine === eventSeq) tableMessage(tb, 6, "error", ex.message);
  }
}

// ------------------------------------------------------------ cấu hình (Cài đặt › Cửa server room)
let picks = null; // { at: địa chỉ + tài khoản đã dùng, doors } từ lần Kiểm tra kết nối; null = nhập ID bằng số
const addr = () => `${$("#dr-url").value.trim().replace(/\/+$/, "")}\n${$("#dr-user").value.trim()}`;

function doorField(value = "") {
  if (!picks) {
    return `<label class="field"><span>ID cửa BioStar</span><input data-k="door_id" type="number" min="1" step="1" required value="${esc(value)}" /></label>`;
  }
  const opts = [["", "Chọn cửa…"], ...picks.doors.map((d) => [String(d.id), d.name ? `${d.name} (ID ${d.id})` : `ID ${d.id}`])];
  if (!opts.some(([v]) => v === String(value))) opts.push([String(value), `ID ${value} (BioStar không trả về)`]);
  return `<label class="field"><span>Cửa trên BioStar</span><select class="select" data-k="door_id" required>${opts.map(([v, t]) =>
    `<option value="${esc(v)}"${v === String(value) ? " selected" : ""}>${esc(t)}</option>`).join("")}</select></label>`;
}

// chỉ thay ô cửa: focus / chữ đang gõ ở ô khác giữ nguyên
function setPicks(next) {
  picks = next;
  $("#dr-door-hint").hidden = !!picks;
  $$('#dr-doors [data-k="door_id"]').forEach((el) => { el.closest("label").outerHTML = doorField(el.value); });
}

function doorRow(d = {}) {
  const el = document.createElement("div");
  el.className = "row door-row";
  el.dataset.key = d.key || "";
  el.innerHTML = `<label class="field"><span>Địa điểm</span><input data-k="site" required maxlength="120" value="${esc(d.site)}" /></label>
    <label class="field"><span>Tên cửa</span><input data-k="name" required maxlength="120" value="${esc(d.name)}" /></label>
    ${doorField(d.door_id)}
    <button type="button" class="btn btn--danger-ghost" data-del>Xóa cửa</button>`;
  return el;
}

const cfgMsg = (kind, text) => {
  const el = $("#dr-cfg-msg");
  el.className = text ? `alert alert--${kind}` : "";
  el.textContent = text;
};

// http:// không mã hoá: ô kiểm tra TLS không có tác dụng (giá trị đã chọn giữ nguyên)
function syncTls() {
  const http = /^http:\/\//i.test($("#dr-url").value.trim());
  $("#dr-http-warn").hidden = !http;
  $("#dr-tls-warn").hidden = http || $("#dr-tls").checked;
  $("#dr-tls").disabled = http;
}

function fillConfig(c) {
  dirty = false;
  $("#dr-enabled").checked = c.enabled;
  $("#dr-url").value = c.base_url;
  $("#dr-user").value = c.username;
  $("#dr-pass").value = "";
  $("#dr-pass").placeholder = c.has_password ? "Để trống = giữ mật khẩu đã lưu" : "Chưa có mật khẩu";
  $("#dr-tls").checked = c.verify_tls;
  syncTls();
  if (picks && picks.at !== addr()) setPicks(null);
  $("#dr-doors").replaceChildren(...c.doors.map(doorRow));
}

let cfgOwner = "";
export async function loadDoorConfig() {
  if (cfgOwner !== state.user) { // người khác đăng nhập trên cùng trang: bỏ thay đổi chưa lưu của người trước
    cfgOwner = state.user;
    dirty = false;
    cfgMsg("", "");
    setPicks(null);
  }
  if (dirty) return;
  try {
    const c = await api("/api/settings/doors");
    if (!dirty) fillConfig(c);
  } catch (ex) {
    cfgMsg("error", ex.message);
  }
}

// ------------------------------------------------------------ vào trang + sự kiện
const visibleNow = () => !document.hidden && state.token && $("#panel-doors").classList.contains("is-active")
  && !$("#app").classList.contains("hidden");

export function loadDoors() {
  if (owner !== state.user) { // người khác đăng nhập trên cùng trang: không để lại lý do / kết quả
    owner = state.user;
    data = null;
    $("#dr-list").innerHTML = `<div class="skeleton"></div>`;
    $("#dr-alerts").innerHTML = "";
  }
  refresh();
  loadEvents();
  window.clearInterval(timer);
  timer = window.setInterval(() => { if (visibleNow()) refresh(); }, REFRESH_MS);
}
document.addEventListener("visibilitychange", () => { if (visibleNow()) refresh(); });

$("#dr-list").addEventListener("input", (e) => syncButtons(e.target.closest("[data-door]")));
$("#dr-list").addEventListener("click", (e) => {
  const b = e.target.closest("[data-act]");
  if (b) send(b.closest("[data-door]"), b.dataset.act);
});

let typing;
["#dr-door", "#dr-from", "#dr-to"].forEach((id) => $(id).addEventListener("change", loadEvents));
["#dr-actor", "#dr-q"].forEach((id) => $(id).addEventListener("input", () => {
  clearTimeout(typing);
  typing = setTimeout(loadEvents, 350);
}));
$("#dr-reload").addEventListener("click", () => { refresh(); loadEvents(); });
$("#dr-verify").addEventListener("click", async () => {
  const el = $("#dr-verify-msg");
  try {
    const r = await api("/api/doors/events/verify");
    el.textContent = r.message;
    el.className = `alert ${r.ok ? "alert--ok" : "alert--error"}`;
  } catch (ex) {
    el.textContent = ex.message;
    el.className = "alert alert--error";
  }
});

$("#dr-form").addEventListener("input", () => {
  dirty = true;
  syncTls();
  if (picks && picks.at !== addr()) { // danh sách của máy chủ / tài khoản khác: tránh chọn nhầm cửa
    setPicks(null);
    cfgMsg("", "");
  }
});
$("#dr-doors").addEventListener("input", (e) => {
  if (!picks || e.target.dataset.k !== "door_id") return;
  const row = e.target.closest(".door-row");
  const name = row.querySelector('[data-k="name"]');
  if (name.value && name.value !== row.dataset.auto) return; // không ghi đè chữ người dùng gõ
  name.value = row.dataset.auto = picks.doors.find((d) => String(d.id) === e.target.value)?.name || "";
});
$("#dr-add").addEventListener("click", () => {
  dirty = true;
  const row = doorRow();
  $("#dr-doors").append(row);
  row.querySelector("input").focus();
});
$("#dr-doors").addEventListener("click", (e) => {
  if (!e.target.closest("[data-del]")) return;
  dirty = true;
  e.target.closest(".door-row").remove();
  $("#dr-add").focus();
});
$("#dr-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const body = {
    enabled: $("#dr-enabled").checked,
    base_url: $("#dr-url").value.trim(),
    username: $("#dr-user").value.trim(),
    verify_tls: $("#dr-tls").checked,
    doors: $$("#dr-doors .door-row").map((row) => {
      const v = (k) => row.querySelector(`[data-k="${k}"]`).value.trim();
      return { key: row.dataset.key || null, site: v("site"), name: v("name"), door_id: Number(v("door_id")) };
    }),
  };
  if ($("#dr-pass").value) body.password = $("#dr-pass").value;
  $("#dr-save").disabled = true;
  try {
    fillConfig(await api("/api/settings/doors", { method: "PUT", body }));
    cfgMsg("ok", "Đã lưu cấu hình cửa");
  } catch (ex) {
    cfgMsg("error", ex.message);
  }
  $("#dr-save").disabled = false;
});
$("#dr-test").addEventListener("click", async (e) => {
  const b = e.currentTarget;
  b.disabled = true;
  cfgMsg("info", "Đang kết nối BioStar…");
  const at = addr(), who = state.user;
  let body; // form chưa sửa: kiểm tra cấu hình đã lưu
  if (dirty) {
    body = { base_url: $("#dr-url").value.trim(), username: $("#dr-user").value.trim(), verify_tls: $("#dr-tls").checked };
    if ($("#dr-pass").value) body.password = $("#dr-pass").value;
  }
  try {
    const r = await api("/api/settings/doors/test", { method: "POST", body });
    if (who !== state.user) cfgMsg("", "");
    else if (at !== addr()) cfgMsg("info", "Địa chỉ / tài khoản đã đổi trong lúc kiểm tra. Bấm Kiểm tra kết nối lại.");
    else if (!r.ok) cfgMsg("error", r.message);
    else {
      setPicks(r.doors.length ? { at, doors: r.doors } : null);
      if (picks && !$("#dr-doors .door-row")) {
        dirty = true;
        $("#dr-doors").append(doorRow());
      }
      cfgMsg("ok", `${r.message}${picks ? ". Chọn cửa ở Danh sách cửa." : ""}`);
    }
  } catch (ex) {
    if (who === state.user) cfgMsg("error", ex.message);
    else cfgMsg("", "");
  }
  b.disabled = false;
});

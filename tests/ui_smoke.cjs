// Smoke test giao diện (Playwright, trình duyệt thật) — gọi qua tests/ui_smoke_test.py.
// Yêu cầu: app ở http://127.0.0.1:8090 + mock Sophos 4460 (tests/run_e2e.sh dựng sẵn).
// In "PASS …" / "FAIL …" / "SKIP …" từng dòng; mã thoát 1 nếu có FAIL.
const path = require("path");

function loadPlaywright() {
  const tries = [process.env.PLAYWRIGHT_PATH, "playwright", "/opt/node-tools/node_modules/playwright"].filter(Boolean);
  for (const p of tries) {
    try { return require(p); } catch {}
  }
  return null;
}

const pw = loadPlaywright();
if (!pw) {
  console.log("SKIP không có Playwright trong môi trường này");
  process.exit(0);
}

const B = "http://127.0.0.1:8090";
let fails = 0;
const chk = (name, ok, extra = "") => {
  if (!ok) fails += 1;
  console.log(`${ok ? "PASS" : "FAIL"} ${name}${extra ? " " + extra : ""}`);
};

async function token(upn) {
  const r = await fetch(`${B}/api/auth/header`, { method: "POST", headers: { "X-SRB-UPN": upn } });
  return (await r.json()).token;
}

async function newPage(browser, { tok, viewport = { width: 1440, height: 1000 } } = {}) {
  const ctx = await browser.newContext({ viewport });
  if (tok) await ctx.addInitScript((t) => localStorage.setItem("sb_token", t), tok);
  const page = await ctx.newPage();
  const errors = [];
  page.on("pageerror", (e) => errors.push(e.message));
  page.on("console", (m) => {
    if (m.type() === "error" && !/Failed to load resource/.test(m.text())) errors.push(m.text());
  });
  page.on("dialog", (d) => d.accept());
  return { ctx, page, errors };
}

// Màn hình hẹp: menu trái là ngăn kéo — mở bằng nút ☰ trước khi chọn mục
const tab = async (page, name) => {
  if (await page.isVisible("#nav-toggle")) {
    await page.click("#nav-toggle");
    await page.waitForSelector("#app.nav-open");
    await page.waitForTimeout(250);
  }
  await page.click(`.tab[data-tab="${name}"]`);
};
const visible = (page, sel) => page.isVisible(sel);
// hộp xác nhận trong app (thay confirm() của trình duyệt): chờ mở rồi bấm nút hành động
const step = (page, n) => page.click(`[data-goto="abs-sec-${n}"]`); // Cài đặt › Tự động chặn: một bước một lúc
const confirmOk = async (page) => {
  await page.waitForSelector("#confirm-dialog[open]");
  await page.click("#confirm-ok");
  await page.waitForSelector("#confirm-dialog:not([open])", { state: "attached" });
};

(async () => {
  const browser = await pw.chromium.launch();
  try {
    // ------------------------------------------------ đăng nhập bằng mật khẩu
    {
      const { ctx, page, errors } = await newPage(browser);
      await page.goto(B + "/");
      await page.waitForSelector("#login-screen:not(.hidden)");
      chk("chưa đăng nhập → màn hình đăng nhập", await visible(page, "#login-form"));
      if (await visible(page, "#local-toggle")) await page.click("#local-toggle");
      await page.fill("#login-user", "soc");
      await page.fill("#login-pass", "sai-mat-khau");
      await page.click('#login-form button[type="submit"]');
      await page.waitForSelector("#login-error:not(.hidden)");
      chk("sai mật khẩu → thông báo lỗi", (await page.textContent("#login-error")).includes("không đúng"));
      await page.fill("#login-pass", "socadmin");
      await page.click('#login-form button[type="submit"]');
      await page.waitForSelector("#app:not(.hidden)");
      chk("đăng nhập mật khẩu chung → vào app", (await page.textContent("#who")).includes("soc"));
      await page.click("#logout");
      await page.waitForSelector("#login-screen:not(.hidden)");
      chk("Thoát → về màn hình đăng nhập", await visible(page, "#login-form"));
      chk("không lỗi JS (đăng nhập)", errors.length === 0, errors.join(" | "));
      await ctx.close();
    }

    // ------------------------------------------------ admin: luồng chính
    const admin = await token("phu.luong@hsc.com.vn");
    const { ctx, page, errors } = await newPage(browser, { tok: admin });
    await page.goto(B + "/");
    await page.waitForSelector("#app:not(.hidden)");
    chk("phiên lưu sẵn → vào thẳng app", (await page.textContent("#who")).includes("phu.luong"));
    chk("admin thấy tab Người dùng", await visible(page, "#tab-users"));

    // Firewall: thêm
    await tab(page, "firewalls");
    await page.fill("#fw-name", "FW-UI");
    await page.fill("#fw-host", "127.0.0.1");
    await page.fill("#fw-port", "4460");
    await page.fill("#fw-user", "apiadmin");
    await page.fill("#fw-pass", "Sophos@123");
    await page.click('#fw-form button[type="submit"]');
    await page.waitForSelector("#fw-list .fw-card");
    chk("thêm firewall → hiện thông báo thành công", await visible(page, "#fw-form-msg.alert--ok"));
    chk("thêm firewall → hiện thẻ firewall", (await page.textContent("#fw-list")).includes("FW-UI"));
    await page.click('#fw-list button[data-act="test"]');
    await page.waitForSelector('#fw-list .chip--ok');
    chk("Kiểm tra kết nối → Kết nối OK", (await page.textContent("#fw-list")).includes("Kết nối OK"));

    // Chặn: chạy thử rồi chặn thật
    await tab(page, "block");
    await page.waitForSelector("#fw-picker input[type=checkbox]");
    await page.fill("#paste-text", "[08:12] SOC: chặn 45.155.204.77 và 185[.]220[.]101[.]0/24, bỏ qua 10.0.0.5");
    await page.waitForFunction(() => document.querySelectorAll("#candidate-list .cand").length === 2);
    chk("bóc IP từ chat (kể cả làm mờ, loại IP nội bộ)", (await page.textContent("#count-chip")).includes("2"));
    const boxes = await page.$$("#fw-picker input[type=checkbox]");
    for (const b of boxes) if (!(await b.isChecked())) await b.check();
    await page.fill("#block-reason", "UI smoke");
    await page.check("#dry-run");
    chk("Chạy thử: nút đổi nhãn 'Chạy thử (không ghi)', không còn là 'Chặn ngay'",
      /^Chạy thử/.test((await page.textContent("#do-block")).trim()));
    await page.click("#do-block");
    await page.waitForSelector("#block-result .result-verdict", { timeout: 30000 });
    chk("chạy thử → 'Chạy thử xong — KHÔNG ghi lên firewall' (kiểu trung tính) + nút 'Chặn thật N IP này'",
      (await page.textContent("#block-result")).includes("KHÔNG ghi lên firewall")
      && !!(await page.$('#block-result .result-verdict.is-dry [data-after="real"]')));
    await page.check("#mode-real");
    chk("Chặn thật: nút chính ghi rõ chế độ + số lượng ('Chặn thật 2 IP trên N firewall')",
      /^Chặn thật 2 IP trên \d+ firewall$/.test((await page.textContent("#do-block")).trim()), await page.textContent("#do-block"));
    await page.click("#do-block");
    await page.waitForSelector("#confirm-dialog[open]");
    chk("chặn thật → màn xác nhận trong app liệt kê IP, firewall, lý do; nút ghi đúng hành động",
      (await page.textContent("#confirm-body")).includes("185.220.101.0/24")
      && (await page.textContent("#confirm-body")).includes("UI smoke")
      && /^Chặn 2 IP trên \d+ firewall$/.test((await page.textContent("#confirm-ok")).trim())
      && (await page.evaluate(() => document.activeElement.id)) === "confirm-cancel",
      await page.textContent("#confirm-ok"));
    await page.keyboard.press("Escape");
    chk("Esc ở màn xác nhận → hủy, không chặn", !(await visible(page, "#confirm-dialog"))
      && !/Đã chặn \d+ IP/.test(await page.textContent("#block-result")));
    await page.focus("#block-reason");
    await page.keyboard.press("Control+Enter");
    chk("Phím tắt: Ctrl+Enter mở màn xác nhận chặn", await visible(page, "#confirm-dialog"));
    await confirmOk(page);
    await page.waitForFunction(() => /Đã chặn 2 IP trên/.test(document.querySelector("#block-result")?.textContent || ""),
      null, { timeout: 30000 });
    chk("chặn thật → câu chốt 'Đã chặn 2 IP trên … firewall' + nút Gỡ chặn / Chặn tiếp",
      !!(await page.$('#block-result [data-after="undo"]')) && !!(await page.$('#block-result [data-after="again"]')));

    // IP Host Group: thấy IP, bỏ chặn
    await tab(page, "groups");
    await page.waitForFunction(() => /45\.155\.204\.77/.test(document.querySelector("#g-table")?.textContent || ""),
      null, { timeout: 20000 });
    chk("IP Host Group hiện IP vừa chặn", true);
    await page.fill("#g-search", "45.155.204.77");
    await page.waitForFunction(() => document.querySelectorAll("#g-table tbody input[type=checkbox]").length === 1);
    await page.check("#g-table tbody input[type=checkbox]");
    await page.click("#do-unblock");
    await confirmOk(page);
    await page.waitForFunction(() => /đã gỡ/.test(document.querySelector("#unblock-result")?.textContent || ""),
      null, { timeout: 30000 });
    chk("gỡ chặn → kết quả 'đã gỡ'", true);

    // Lịch sử thay đổi + kiểm tra chuỗi băm
    await tab(page, "changes");
    await page.waitForSelector("#c-list .cb");
    chk("Lịch sử thay đổi có bản ghi", (await page.$$("#c-list .cb")).length >= 2);
    await page.click("#c-verify");
    await page.waitForSelector("#c-verify-msg.alert--ok");
    chk("kiểm tra chuỗi băm → toàn vẹn", (await page.textContent("#c-verify-msg")).includes("Toàn vẹn"));

    // Audit
    await tab(page, "audit");
    await page.waitForFunction(() => document.querySelectorAll("#a-table tbody tr td.mono").length > 0);
    chk("Audit log có dòng", (await page.textContent("#a-table")).includes("UI smoke"));

    // Người dùng
    await tab(page, "users");
    await page.waitForSelector("#u-table tbody tr");
    await page.fill("#u-username", "ui.smoke");
    await page.fill("#u-display", "UI Smoke");
    await page.fill("#u-pass", "Matkhau12345");
    await page.fill("#u-pass2", "Matkhau12345");
    await page.click('#u-form button[type="submit"]');
    await page.waitForFunction(() => /ui\.smoke/.test(document.querySelector("#u-table")?.textContent || ""));
    chk("tạo người dùng → hiện trong bảng", true);

    // VPN: đồng bộ (tài khoản + rule, chỉ đọc) → dashboard thời hạn
    await tab(page, "vpn");
    await page.waitForSelector("#panel-vpn.is-active");
    await page.click("#v-sync");
    await page.waitForFunction(() => document.querySelectorAll("#vr-table tbody tr[data-rule]").length === 8,
      null, { timeout: 30000 });
    chk("VPN: đồng bộ → bảng rule thời hạn (8 rule trong group VPN)", true);
    chk("VPN: 'Cần xử lý' + một dải lọc 8 trạng thái",
      (await page.$$("#vr-cards .vr-strip [data-status]")).length === 8
      && /Cần xử lý|Không có rule nào cần xử lý/.test(await page.textContent("#vr-cards .vr-todo")));
    await page.click('#vr-cards [data-status="unreadable"]');
    await page.waitForFunction(() => document.querySelectorAll("#vr-table tbody tr[data-rule]").length === 1);
    chk("VPN: bấm thẻ → lọc theo trạng thái", (await page.getAttribute('#vr-cards [data-status="unreadable"]', "aria-pressed")) === "true");
    chk("VPN: link CSV theo bộ lọc", (await page.getAttribute("#vr-export", "href")).includes("status=unreadable"));
    await page.click('#vr-cards [data-status="unreadable"]');
    await page.waitForFunction(() => document.querySelectorAll("#vr-table tbody tr[data-rule]").length === 8);
    chk("VPN: bấm lại thẻ → bỏ lọc", true);
    await page.click("#vr-table tbody tr[data-rule] .rule-name");
    await page.waitForSelector("#modal[open] .kv");
    chk("VPN: chi tiết rule (dialog) có lịch sử", (await page.textContent("#modal")).includes("Lịch sử"));
    await page.keyboard.press("Escape");
    await page.waitForFunction(() => !document.querySelector("#modal").open);
    chk("VPN: Esc đóng chi tiết", true);
    await page.click('#v-view [data-view="accounts"]');
    await page.waitForFunction(() => document.querySelectorAll("#v-table tbody tr td.nowrap").length > 0);
    chk("VPN: view Tài khoản", (await page.$$("#v-table tbody tr")).length === 5);
    await page.fill("#v-q", "rms");
    await page.waitForFunction(() => document.querySelectorAll("#v-table tbody tr").length === 2);
    chk("VPN: lọc tài khoản theo nhóm/từ khóa", true);
    await page.fill("#v-q", "");
    await page.click('#v-view [data-view="history"]');
    await page.waitForSelector("#vh-list .hist li");
    await page.click("#vh-verify");
    await page.waitForSelector("#vh-verify-msg.text-ok");
    chk("VPN: lịch sử + kiểm tra chuỗi băm", (await page.textContent("#vh-verify-msg")).includes("Toàn vẹn"));
    await page.click('#v-view [data-view="rules"]');

    // Đồng bộ group: admin thấy tab, mở được, có nút Xem trước; Áp dụng tắt tới khi có bản xem trước
    await page.goto(B + "/#groupsync");
    await page.reload();
    await page.waitForSelector("#panel-groupsync.is-active");
    await page.waitForFunction(() => document.querySelectorAll("#gs-group option").length > 0);
    chk("Đồng bộ group: tab hiện với admin, có chọn group + nút Xem trước, Áp dụng đang tắt",
      await visible(page, "#tab-groupsync") && await visible(page, "#gs-preview") && await page.isDisabled("#gs-apply")
      && (await page.textContent("#gs-group")).includes("SCANPORT GROUP"));
    chk("Đồng bộ group: admin thấy card danh sách + ô nhập, SCANPORT GROUP cố định",
      await visible(page, "#gs-new") && await visible(page, "#gs-add") && (await page.textContent("#gs-list")).includes("cố định"));
    await page.fill("#gs-new", "SYNC TEST GROUP");
    await page.click("#gs-add");
    await confirmOk(page);
    await page.waitForFunction(() => document.querySelector("#gs-group").textContent.includes("SYNC TEST GROUP"));
    chk("Đồng bộ group: thêm SYNC TEST GROUP qua UI, dropdown có tên này", true);
    await page.click('#gs-list [data-del="SYNC TEST GROUP"]');
    await confirmOk(page);
    await page.waitForFunction(() => !document.querySelector("#gs-group").textContent.includes("SYNC TEST GROUP"));
    chk("Đồng bộ group: xoá lại, dropdown không còn", true);

    // License: tab, bảng hoặc trạng thái rỗng, form cài đặt License + Kênh thông báo
    await tab(page, "licenses");
    await page.waitForSelector("#panel-licenses.is-active");
    await page.waitForSelector("#l-table tbody tr");
    chk("License: có bảng hoặc trạng thái rỗng, chip đếm, nút admin", (await page.$$("#l-cards [data-status]")).length === 4
      && await visible(page, "#l-add") && await visible(page, "#l-sync"));
    // nhóm theo serial: nhập tay 2 gói cùng serial → 1 hàng nhóm, mở sẵn khi lọc, thu / bung được, công tắc nhắc gọi API
    for (const [product, end] of [["Smoke Support", "2031-01-01"], ["Smoke Trial", "2021-01-01"]])
      await fetch(`${B}/api/licenses`, { method: "POST", headers: { "X-Auth-Token": admin, "Content-Type": "application/json" },
        body: JSON.stringify({ vendor: "sophos", serial: "SMOKE-GRP-1", product, end_date: end, device_name: "FW-SMOKE" }) });
    await page.fill("#l-q", "SMOKE-GRP-1");
    await page.waitForSelector('#l-table tr.lic-group [data-alert="SMOKE-GRP-1"]');
    chk("License: nhóm serial có hàng đầu nhóm, mở sẵn khi có lọc q",
      (await page.$$("#l-table tr.lic-group")).length === 1 && (await page.$$("#l-table tr.lic-pkg")).length === 2
      && (await page.getAttribute("#l-table [data-toggle]", "aria-expanded")) === "true");
    await page.click("#l-table [data-toggle]");
    chk("License: thu gọn nhóm", (await page.$$("#l-table tr.lic-pkg")).length === 0
      && (await page.getAttribute("#l-table [data-toggle]", "aria-expanded")) === "false");
    await page.click("#l-table [data-toggle]");
    chk("License: bung lại nhóm", (await page.$$("#l-table tr.lic-pkg")).length === 2);
    if (process.env.LIC_SHOT) await page.screenshot({ path: process.env.LIC_SHOT });
    await page.uncheck('#l-table [data-alert="SMOKE-GRP-1"]');
    await page.waitForSelector('#l-table [data-alert="SMOKE-GRP-1"]:not(:checked)');
    chk("License: tắt nhắc qua công tắc → API ghi nhận",
      (await (await fetch(`${B}/api/licenses`, { headers: { "X-Auth-Token": admin } })).json()).items
        .filter((i) => i.serial === "SMOKE-GRP-1").every((i) => i.alert === false));
    await page.fill("#l-q", "");
    await tab(page, "settings");
    await page.click('#st-nav [data-st="license"]');
    chk("Cài đặt › License: có form", await visible(page, "#ls-form") && await visible(page, "#ls-s-id") && await visible(page, "#ls-w-base"));
    await page.waitForFunction(() => !document.querySelector("#ls-save").disabled);
    await page.fill("#ls-days", "400");
    await page.click("#ls-save");
    chk("Cài đặt › License: mốc nhắc sai bị chặn ở client", (await page.textContent("#ls-msg")).includes("0 đến 365"));
    await page.click('#st-nav [data-st="chat"]');
    chk("Cài đặt › Kênh thông báo: có form Teams + Discord", await visible(page, "#chat-teams-form") && await visible(page, "#chat-discord-url"));

    // Cài đặt (admin): ngưỡng sắp hết hạn
    await tab(page, "settings");
    chk("Cài đặt: có 7 nhóm (Tự động chặn, VPN & rà soát, Email & thông báo, License, Kênh thông báo, Cửa server room, Giao diện)",
      (await page.$$eval("#st-nav [data-st]", (xs) => xs.map((x) => x.dataset.st))).join(",") === "autoblock,vpn,mail,license,chat,doors,general");
    await page.click('#st-nav [data-st="vpn"]');
    chk("Cài đặt: chọn nhóm → chỉ hiện nhóm đó", await visible(page, "#vs-form") && !(await visible(page, "#ab-form"))
      && !(await visible(page, "#smtp-form")));
    await page.waitForFunction(() => document.querySelector("#vs-days").value !== "");
    chk("Cài đặt VPN: phạm vi firewall là lựa chọn tường minh 'Tất cả firewall đang bật' (ô firewall bị khóa)",
      await page.isChecked("#vs-scope-all") && (await page.$$("#vs-fws input:disabled")).length > 0);
    chk("Cài đặt rà soát: có ô Email team Security (Cc)", await visible(page, "#rs-cc"));
    await page.fill("#rs-cc", "sec@hsc.com.vn\nit.sec@hsc.com.vn");
    await page.click('#rs-form button[type="submit"]');
    await page.waitForSelector("#rs-msg.alert--ok, #rs-msg.alert--success, #rs-msg:not(.hidden)");
    await page.reload();
    await page.waitForSelector("#panel-settings.is-active");
    await page.waitForFunction(() => document.querySelector("#rs-cc").value !== "");
    chk("Cài đặt rà soát: Cc Security giữ sau khi tải lại", (await page.inputValue("#rs-cc")) === "sec@hsc.com.vn\nit.sec@hsc.com.vn");
    await page.fill("#rs-cc", "");
    await page.click('#rs-form button[type="submit"]');
    await page.waitForFunction(() => document.querySelector("#rs-msg").textContent.includes("Đã lưu"));
    await page.check("#vs-scope-pick");
    await page.click('#vs-form button[type="submit"]');
    await page.waitForSelector("#vs-msg.alert--error");
    chk("Cài đặt VPN: 'Chỉ các firewall chọn' mà không tick firewall nào → báo lỗi, không lưu",
      (await page.textContent("#vs-msg")).includes("ít nhất một firewall"));
    await page.check("#vs-scope-all");
    await page.fill("#vs-days", "45");
    await page.click('#vs-form button[type="submit"]');
    await page.waitForSelector("#vs-msg.alert--ok");
    chk("Cài đặt: lưu ngưỡng VPN", (await page.textContent("#vs-meta")).includes("phu.luong"));
    // SMTP (để tắt), thông báo, đại diện team, hàng đợi
    await page.click('#st-nav [data-st="mail"]');
    await page.fill("#smtp-host", "smtp.example.invalid");
    await page.fill("#smtp-port", "587");
    await page.fill("#smtp-user", "soc");
    await page.fill("#smtp-pass", "Bi-mat-SMTP-1");
    await page.fill("#smtp-from", "soc-rapid-block@hsc.com.vn");
    await page.click('#smtp-form button[type="submit"]');
    await page.waitForSelector("#smtp-msg.alert--ok");
    chk("Cài đặt: lưu SMTP, mật khẩu không hiện lại", (await page.inputValue("#smtp-pass")) === ""
      && (await page.getAttribute("#smtp-pass", "placeholder")).includes("đã lưu")
      && (await page.textContent("#smtp-state")) === "Đang tắt");
    // Kiểm tra kết nối SMTP: tên miền .invalid không phân giải → ✗ ở bước Kết nối; host trống → 400
    await page.click("#smtp-check");
    await page.waitForFunction(() => !document.querySelector("#smtp-check-result").classList.contains("hidden")
      && !document.querySelector("#smtp-check").disabled);
    const ckTxt = await page.textContent("#smtp-check-result");
    chk("Cài đặt: Kiểm tra kết nối SMTP báo ✗ ở bước Kết nối, nút bật lại, form không đổi",
      ckTxt.includes("✗") && ckTxt.includes("Kiểm tra không thành công ở bước: Kết nối") && ckTxt.includes("Chưa lưu cấu hình")
      && (await page.textContent("#smtp-check")) === "Kiểm tra kết nối"
      && (await page.inputValue("#smtp-host")) === "smtp.example.invalid" && (await page.inputValue("#smtp-port")) === "587", ckTxt);
    await page.fill("#smtp-host", "");
    await page.click("#smtp-check");
    await page.waitForFunction(() => document.querySelector("#smtp-check-result").textContent.includes("Nhập máy chủ SMTP"));
    chk("Cài đặt: Kiểm tra kết nối với host trống báo 'Nhập máy chủ SMTP'", true);
    await page.fill("#smtp-host", "smtp.example.invalid");
    await page.check("#nt-enabled");
    await page.fill("#nt-infra", "infra@hsc.com.vn");
    await page.click('#nt-form button[type="submit"]');
    await page.waitForSelector("#nt-msg.alert--ok");
    chk("Cài đặt: bật thông báo hạn VPN", true);
    // Cảnh báo Infra: mặc định → đổi → giữ sau tải lại → ngưỡng sai báo lỗi tiếng Việt
    chk("Cài đặt: cảnh báo Infra có mặc định (bật, 15 phút, bật)", (await page.isChecked("#nt-fwdown"))
      && (await page.inputValue("#nt-fwmin")) === "15" && (await page.isChecked("#nt-drift")));
    await page.fill("#nt-fwmin", "30");
    await page.uncheck("#nt-drift");
    await page.click('#nt-form button[type="submit"]');
    await page.waitForSelector("#nt-msg.alert--ok");
    await page.reload();
    await page.waitForSelector("#app:not(.hidden)");
    await tab(page, "settings");
    await page.click('#st-nav [data-st="mail"]');
    await page.waitForFunction(() => document.querySelector("#nt-fwmin").value === "30");
    chk("Cài đặt: cảnh báo Infra giữ sau khi tải lại", (await page.inputValue("#nt-fwmin")) === "30"
      && !(await page.isChecked("#nt-drift")) && (await page.isChecked("#nt-fwdown")));
    await page.fill("#nt-fwmin", "3");
    await page.click('#nt-form button[type="submit"]');
    await page.waitForSelector("#nt-msg.alert--error");
    chk("Cài đặt: phút < 5 báo lỗi tiếng Việt", /[ạảãàáâấầẩẫậắằẳẵặêếềểễệôốồổỗộơớờởỡợưứừửữự]|phút|Ngưỡng|không/i.test(await page.textContent("#nt-msg")), await page.textContent("#nt-msg"));
    await page.fill("#nt-fwmin", "15");
    await page.check("#nt-drift");
    await page.click('#nt-form button[type="submit"]');
    await page.waitForSelector("#nt-msg.alert--ok");
    // Group VPN & đại diện (mục VPN & rà soát): tên, đại diện, gán user VPN bằng chip
    await page.click('#st-nav [data-st="vpn"]');
    // Gợi ý từ tên rule → bỏ tick 1 user → Chọn → group mới vào bảng, con trỏ ở ô email đại diện
    await page.click("#tc-suggest");
    await page.waitForSelector("#tc-sugg .tc-sg");
    const sgText = await page.textContent("#tc-sugg");
    chk("Gợi ý group: RMS RESEARCH (group mới) với user của rule", sgText.includes("RMS RESEARCH") && sgText.includes("Group mới")
      && sgText.includes("chau.nb@hsc.com.vn") && sgText.includes("nhan.ndt@hsc.com.vn"));
    const sgIdx = await page.$$eval("#tc-sugg .tc-sg", (els) => els.findIndex((x) => x.textContent.includes("RMS RESEARCH")));
    for (const cb of await page.$$("#tc-sugg .tc-sg__pick")) {
      if ((await cb.getAttribute("data-i")) !== String(sgIdx)) await cb.uncheck();
    }
    await page.uncheck(`#tc-sugg .tc-sg__user[data-i="${sgIdx}"][value="nhan.ndt@hsc.com.vn"]`);
    await page.click("#tc-sg-apply");
    chk("Chọn gợi ý → 1 dòng group RMS RESEARCH (đánh dấu mới) chỉ với user đã tick, focus ô email đại diện",
      (await page.$$("#tc-table tbody tr")).length === 1
      && (await page.inputValue("#tc-table tbody tr.is-new .tc-team")) === "RMS RESEARCH"
      && (await page.$$('#tc-table tr.is-new .tc-m')).length === 1
      && (await page.evaluate(() => document.activeElement?.classList.contains("tc-emails"))));
    await page.fill("#tc-table tbody tr:first-child .tc-emails", "rms.lead@hsc.com.vn");
    chk("Group VPN: có thay đổi → thanh 'Có thay đổi chưa lưu' + Hoàn tác",
      (await page.textContent("#tc-dirty")).includes("chưa lưu") && await visible(page, "#tc-undo"));
    // sửa thành viên bằng tay: dán 2 user, bỏ 1
    await page.fill("#tc-table tbody tr:first-child .tc-madd", "x1@hsc.com.vn, nhan.ndt@hsc.com.vn");
    await page.press("#tc-table tbody tr:first-child .tc-madd", "Enter");
    chk("Group VPN: dán 2 user → thêm 2 chip thành viên",
      (await page.$$("#tc-table tbody tr:first-child .tc-m")).length === 3);
    await page.click('#tc-table .tc-m[data-u="x1@hsc.com.vn"] .tc-m__x');
    chk("Group VPN: bấm × bỏ user khỏi group", (await page.$$("#tc-table tbody tr:first-child .tc-m")).length === 2);
    await page.click("#tc-save");
    await page.waitForFunction(() => /Đã lưu/.test(document.querySelector("#tc-msg").textContent));
    chk("Cài đặt: lưu group VPN (đại diện + 2 user), hết trạng thái chưa lưu", (await page.textContent("#tc-msg")).includes("1 group VPN")
      && (await page.textContent("#tc-dirty")) === "" && !(await visible(page, "#tc-undo"))
      && (await page.$$('#tc-table .tc-m[data-u="chau.nb@hsc.com.vn"]')).length === 1
      && (await page.$$('#tc-table .tc-m[data-u="nhan.ndt@hsc.com.vn"]')).length === 1);
    // Lọc nhanh theo user / group
    await page.click("#tc-add");
    await page.fill("#tc-table tbody tr:last-child .tc-team", "IT");
    await page.fill("#tc-filter", "nhan.ndt");
    chk("Lọc theo user: chỉ còn group chứa user, báo user → group",
      (await page.$$("#tc-table tbody tr:not([hidden])")).length === 1
      && (await page.textContent("#tc-filter-msg")).includes("nhan.ndt@hsc.com.vn → RMS RESEARCH"));
    await page.fill("#tc-filter", "it");
    chk("Lọc theo tên group", (await page.$$("#tc-table tbody tr:not([hidden])")).length >= 1
      && !(await page.isHidden("#tc-table tbody tr:last-child")));
    await page.fill("#tc-filter", "");
    await page.click("#tc-table tbody tr:last-child .tc-del");
    await page.waitForSelector("#confirm-dialog[open]");
    chk("Xóa group: hỏi xác nhận, nút ghi 'Xóa group'", (await page.textContent("#confirm-ok")).trim() === "Xóa group");
    await confirmOk(page);
    chk("Xóa group IT chưa lưu → bảng về như bản đã lưu (hết chưa lưu)", (await page.$$("#tc-table tbody tr")).length === 1
      && (await page.textContent("#tc-dirty")) === "");
    await page.click('#st-nav [data-st="mail"]');
    await page.click("#ob-run");
    await page.waitForFunction(() => /nằm chờ|Xếp hàng/.test(document.querySelector("#ob-note").textContent));
    chk("Cài đặt: Chạy ngay → thư nằm chờ khi SMTP tắt", (await page.textContent("#ob-note")).includes("nằm chờ"));

    // Tooltip hướng dẫn cạnh mục cấu hình
    const ntip = await page.$$eval(".tip", (xs) => xs.length);
    chk("Tooltip: có nút ⓘ hướng dẫn ở các mục cấu hình", ntip >= 40, ntip);
    await page.click('#st-nav [data-st="autoblock"]');
    await page.click('[data-goto="abs-sec-3"]');
    chk("Cài đặt: bấm bước 3 → chỉ hiện bước 3 (Lịch & giới hạn)", await visible(page, "#abs-sec-3")
      && !(await visible(page, "#abs-sec-1")) && (await page.getAttribute('[data-goto="abs-sec-3"]', "aria-current")) === "step");
    await page.hover('#abs-limit');
    await page.focus('label:has(#abs-limit) .tip');
    await page.waitForSelector("#tip-pop:not([hidden])");
    chk("Tooltip: focus nút ⓘ → hiện hướng dẫn, gắn aria-describedby",
      (await page.textContent("#tip-pop")).includes("60 phút")
      && (await page.getAttribute('label:has(#abs-limit) .tip', "aria-describedby")) === "tip-pop");
    await page.keyboard.press("Escape");
    await page.waitForSelector("#tip-pop", { state: "hidden" });
    chk("Tooltip: Esc đóng hướng dẫn", true);
    await page.click('label:has(#abs-weekend) .tip');
    chk("Tooltip: bấm ⓘ trong nhãn checkbox không đổi trạng thái checkbox", await page.isChecked("#abs-weekend")
      && !(await page.isHidden("#tip-pop")));
    await page.click("#panel-settings h2");

    // Tự động chặn từ Teams (admin): cấu hình Graph, chọn tài khoản SOC từ người gửi gần đây, whitelist, bật
    const G = "http://127.0.0.1:4470";
    const SOC = "11111111-2222-3333-4444-555555555555";
    const say = (html) => fetch(`${G}/_post`, { method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ sender_id: SOC, name: "SOC Ca đêm", html }) });
    await fetch(`${G}/_reset`, { method: "POST" });
    await say("<p>Dạ chào các anh</p>");
    await step(page, 1);
    await page.fill("#abs-tenant", "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee");
    await page.fill("#abs-client", "12345678-1234-1234-1234-123456789abc");
    await page.fill("#abs-secret", "graph-secret");
    await page.fill("#abs-chat", "19:mockchat@thread.v2");
    await page.click("#abs-test");
    await page.waitForSelector("#abs-test-out .alert--ok");
    await step(page, 2);
    await page.waitForSelector(`#abs-seen [data-add="${SOC}"]`);
    chk("Tự động chặn: Kiểm tra kết nối → liệt kê người gửi gần đây", true);
    chk("Tự động chặn: nút Kiểm tra kết nối giữ nhãn sau khi chạy xong",
      (await page.textContent("#abs-test")).trim() === "Kiểm tra kết nối", await page.textContent("#abs-test"));
    await page.click(`#abs-seen [data-add="${SOC}"]`);
    chk("Tự động chặn: chọn tài khoản SOC từ người gửi", (await page.textContent("#abs-senders")).includes(SOC));
    await step(page, 4);
    chk("Tự động chặn: mặc định có whitelist HSC / Akamai / Đối tác",
      (await page.$$eval("#abs-wl [data-wl-name]", (xs) => xs.map((x) => x.value))).join(",") === "HSC,Akamai,Đối tác");
    await page.fill('#abs-wl [data-wl-text="1"]', "23.32.0.0/11   # Akamai edge\n104.64.0.0/10");
    chk("Tự động chặn: đếm số dòng whitelist khi nhập", (await page.textContent('[data-wl-count="1"]')) === "2 dòng");
    await page.click("#abs-wl-add");
    await page.fill('#abs-wl [data-wl-name="3"]', "Nhà cung cấp SOC");
    await page.fill('#abs-wl [data-wl-text="3"]', "45.117.80.0/22");
    await step(page, 5);
    await page.fill("#abs-reply-url", "http://127.0.0.1:4470/_workflow?sig=bi-mat");
    await page.check("#abs-reply");
    await page.click("#abs-reply-test");
    await page.waitForSelector("#abs-msg.alert--ok");
    chk("Tự động chặn: gửi thử trả lời vào group chat qua Workflows",
      (await page.textContent("#abs-msg")).includes("INFRA ĐÃ BLOCK 192.0.2.1 THEO YÊU CẦU LÚC"));
    chk("Tự động chặn: nút Gửi thử giữ nhãn sau khi gửi xong",
      (await page.textContent("#abs-reply-test")).trim() === "Gửi thử", await page.textContent("#abs-reply-test"));
    chk("Tự động chặn: URL webhook không hiện lại, chỉ tên máy",
      (await page.inputValue("#abs-reply-url")) === "" && (await page.getAttribute("#abs-reply-url", "placeholder")).includes("127.0.0.1"));
    chk("Tự động chặn: lịch mặc định 18:00–08:00 + cả ngày cuối tuần",
      (await page.inputValue("#abs-wstart")) === "18:00" && (await page.isChecked("#abs-weekend")));
    await step(page, 3);
    await page.click("#abs-hol-add");
    await page.fill('#abs-hol [data-k="name"]', "Nghỉ lễ thử");
    await page.uncheck("#abs-window");
    await page.fill("#abs-poll", "5");
    await step(page, 1);
    await page.check("#abs-enabled");
    await page.click('#ab-form button[type="submit"]');
    await page.waitForFunction(() => /Đã lưu/.test(document.querySelector("#abs-msg").textContent));
    chk("Tự động chặn: lưu + bật, chu kỳ 5 phút", (await page.textContent("#abs-msg")).includes("5 phút")
      && (await page.textContent("#ab-cfg-state")) === "Đang bật");
    chk("Tự động chặn: secret không hiện lại", (await page.inputValue("#abs-secret")) === "");
    chk("Tự động chặn: lưu ngày lễ", (await page.inputValue('#abs-hol [data-k="name"]')) === "Nghỉ lễ thử");
    await say("<p>ĐỀ XUẤT CỦA SOC: BLOCK IP 185.220.101.7</p><p>ĐỀ XUẤT CỦA SOC: BLOCK IP 23.33.1.1</p>");
    await tab(page, "autoblock");
    await page.waitForSelector("#panel-autoblock.is-active");
    await page.waitForSelector("#ab-cards .ab-seg");
    chk("Tự động chặn: một dòng trạng thái thay cho 5 ô số", /Tự động chặn (BẬT|TẮT)/.test(await page.textContent("#ab-cards"))
      && /giới hạn \d+/.test(await page.textContent("#ab-cards")));
    chk("Tự động chặn: nhật ký 'Tất cả lệnh' thu gọn mặc định", !(await page.$eval("#ab-all-wrap", (d) => d.open)));
    await page.click("#ab-all-wrap > summary");
    await page.click("#ab-poll");
    await page.waitForFunction(() => /23\.33\.1\.1/.test(document.querySelector("#ab-pending").textContent));
    chk("Tự động chặn: IP thuộc whitelist Akamai → chờ duyệt, có nhãn whitelist",
      (await page.textContent("#ab-pending")).includes("Thuộc whitelist Akamai (23.32.0.0/11)")
      && !!(await page.$("#ab-pending tr.is-wl")));
    await page.waitForFunction(() => /185\.220\.101\.7[\s\S]*Đã chặn/.test(document.querySelector("#ab-all").textContent), null, { timeout: 15000 }).catch(() => {});
    if (!/Đã chặn/.test(await page.textContent("#ab-all"))) {
      await page.selectOption("#ab-status", "blocked");
      await page.waitForFunction(() => /185\.220\.101\.7/.test(document.querySelector("#ab-all").textContent));
      await page.selectOption("#ab-status", "");
    }
    chk("Tự động chặn: IP thường → tự chặn", true);
    await page.click("#ab-all [data-ev]");
    await page.waitForSelector("#modal[open] .ev-text");
    chk("Tự động chặn: nút Bằng chứng → bản chụp tin gốc + SHA-256 + link tải JSON",
      (await page.textContent("#modal .ev-text")).includes("ĐỀ XUẤT CỦA SOC: BLOCK IP")
      && /evidence\.json\?token=/.test(await page.getAttribute("#modal a[download]", "href"))
      && (await page.textContent("#modal")).includes("toàn vẹn"));
    await page.click("#modal [data-close]");
    await page.waitForFunction(() => /Đã báo Teams/.test(document.querySelector("#ab-all").textContent), null, { timeout: 15000 }).catch(() => {});
    if (!/Đã báo Teams/.test(await page.textContent("#ab-all"))) { await page.selectOption("#ab-status", ""); await page.waitForTimeout(800); }
    chk("Tự động chặn: cột ghi chú hiện 'Đã báo Teams'", /Đã báo Teams/.test(await page.textContent("#ab-all")));
    await page.click("#ab-pending [data-approve]");
    await confirmOk(page);
    await page.waitForFunction(() => !/23\.33\.1\.1/.test(document.querySelector("#ab-pending").textContent), null, { timeout: 20000 });
    chk("Tự động chặn: quản trị viên Approve IP whitelist → rời danh sách chờ", true);
    await page.click("#ab-off");
    await confirmOk(page);
    await page.waitForSelector("#ab-banner .alert--warn");
    chk("Tự động chặn: Tắt khẩn cấp → banner cảnh báo, hiện nút Bật lại", await visible(page, "#ab-on"));
    await page.click("#ab-on");
    await page.waitForFunction(() => !document.querySelector("#ab-banner .alert--warn"));
    await page.click("#ab-verify");
    await page.waitForSelector("#ab-verify-msg .chip--ok");
    chk("Tự động chặn: kiểm tra chuỗi băm nhật ký", true);

    // Báo cáo: Executive Summary, chọn kỳ / chọn trên lịch, link tải PDF / Excel, form gửi email
    await tab(page, "reports");
    await page.waitForFunction(() => document.querySelector("#rp-headline").textContent.includes("Trong 7 ngày"));
    chk("Báo cáo: Executive Summary + 6 thẻ chỉ số + biểu đồ 7 cột", (await page.$$("#rp-cards .status-card")).length === 6
      && (await page.$$("#rp-chart .rp-bar")).length === 7);
    chk("Báo cáo: link tải PDF / Excel kèm kỳ + token", /blocks\.pdf\?days=7&token=/.test(await page.getAttribute("#rp-pdf", "href"))
      && /blocks\.xlsx\?days=7&token=/.test(await page.getAttribute("#rp-xlsx", "href")));
    await page.click('#rp-seg [data-days="30"]');
    await page.waitForFunction(() => document.querySelectorAll("#rp-chart .rp-bar").length === 30);
    chk("Báo cáo: chọn 30 ngày → 30 cột", true);
    await page.click('#rp-seg [data-days="custom"]');
    const from3 = await page.evaluate(() => {
      const d = new Date(Date.now() - 2 * 86400000);
      return d.toLocaleDateString("sv-SE", { timeZone: "Asia/Ho_Chi_Minh" });
    });
    await page.fill("#rp-from", from3);
    await page.click("#rp-apply");
    await page.waitForFunction(() => document.querySelectorAll("#rp-chart .rp-bar").length === 3);
    chk("Báo cáo: chọn trên lịch 3 ngày → link tải theo from/to", /from=\d{4}-\d\d-\d\d&to=/.test(await page.getAttribute("#rp-pdf", "href")));
    const pdfResp = await page.evaluate(async (u) => { const r = await fetch(u); return [r.status, r.headers.get("content-type")]; },
      await page.getAttribute("#rp-pdf", "href"));
    chk("Báo cáo: tải PDF từ giao diện", pdfResp[0] === 200 && pdfResp[1] === "application/pdf", JSON.stringify(pdfResp));
    chk("Báo cáo: admin thấy form gửi email", await visible(page, "#rp-mail"));
    await page.fill("#rp-to-addr", "sep@hsc.com.vn");
    await page.click("#rp-send");
    await page.waitForSelector("#rp-mail-msg.alert--error");
    chk("Báo cáo: SMTP đang tắt → báo lỗi rõ ràng", (await page.textContent("#rp-mail-msg")).includes("TẮT"));
    chk("Báo cáo: nút gửi email giữ nhãn sau khi báo lỗi", !!(await page.textContent("#rp-send")).trim()
      && !(await page.isDisabled("#rp-send")), await page.textContent("#rp-send"));

    // Rà soát định kỳ (admin): mở đợt, quyết định (thu hồi cần lý do), tiến độ theo team
    await tab(page, "review");
    await page.waitForSelector("#panel-review.is-active");
    chk("Rà soát: 2 phần Việc của tôi / Quản lý đợt, mặc định Việc của tôi",
      await visible(page, "#rv-views") && await visible(page, "#rv-mine") && !(await visible(page, "#rv-admin")));
    await page.click('#rv-views [data-rv-view="manage"]');
    await page.click("#rv-open");
    await confirmOk(page);
    await page.waitForFunction(() => /Đang mở/.test(document.querySelector("#rv-camps")?.textContent || ""));
    chk("Rà soát: admin mở đợt; nút Mở đợt tắt kèm lý do; Đóng đợt là nút viền đỏ",
      (await page.$$("#rv-scopes .rv-scope")).length === 2 && await page.isDisabled("#rv-open")
      && (await page.textContent("#rv-open-hint")).includes("đóng đợt đó trước")
      && !!(await page.$("#rv-camps .btn--danger-ghost[data-close]")));
    await page.click('#rv-views [data-rv-view="mine"]');
    await page.waitForSelector("#rv-list .rv-item");
    const first = await page.getAttribute("#rv-list .rv-item [data-dec='revoke']", "data-id");
    await page.click(`#rv-list [data-dec='revoke'][data-id='${first}']`);
    await page.waitForSelector("#rv-comment");
    await page.click(`[data-confirm='${first}']`);
    await page.waitForTimeout(400);
    chk("Rà soát: thu hồi không lý do bị từ chối", !!(await page.$(`#rv-item-${first}`)));
    await page.fill("#rv-comment", "Không còn nhu cầu");
    await page.click(`[data-confirm='${first}']`);
    await page.waitForFunction((id) => !document.querySelector(`#rv-item-${id}`), first);
    chk("Rà soát: thu hồi kèm lý do → rời danh sách chưa quyết định", true);
    // Email rà soát theo group (ISO 27001): bản nháp sửa được, tải .eml
    await page.click('#rv-views [data-rv-view="manage"]');
    await page.waitForSelector('#rv-mail-table [data-draft="rms research"]');
    chk("Rà soát: bảng email theo group có đại diện RMS RESEARCH",
      (await page.textContent("#rv-mail-table")).includes("rms.lead@hsc.com.vn"));
    await page.click('#rv-mail-table [data-draft="rms research"]');
    await page.waitForSelector("#modal[open] #dm-body");
    chk("Email rà soát: tiêu đề ISO 27001 + nội dung A.5.18 + user của group",
      (await page.inputValue("#dm-subject")).includes("ISO 27001")
      && (await page.inputValue("#dm-body")).includes("A.5.18"));
    const mark = "[BẢNG TÀI KHOẢN VPN]";
    chk("Email rà soát: có dòng gợi ý giữ chỗ bảng; body có dòng mark, không còn mục 'Quyền truy cập cần xác nhận'",
      (await page.textContent("#dm-mark-hint")).includes(mark)
      && (await page.inputValue("#dm-body")).includes(mark)
      && !(await page.inputValue("#dm-body")).includes("Quyền truy cập cần xác nhận"));
    const attachLine = "Infra gửi kèm file Excel";
    chk("Email rà soát: có #dm-xlsx đang chọn + tên file .xlsx",
      (await page.isChecked("#dm-xlsx")) && /\.xlsx/.test(await page.textContent("#draft-form .mono")));
    const bodyOn = await page.inputValue("#dm-body");
    await page.uncheck("#dm-xlsx");
    const bodyOff = await page.inputValue("#dm-body");
    await page.check("#dm-xlsx");
    const bodyBack = await page.inputValue("#dm-body");
    chk("Email rà soát: bỏ chọn đính kèm gỡ câu nhắc file, chọn lại chèn đúng 1 lần trước 'Cách phản hồi:'",
      bodyOn.includes(attachLine) && !bodyOff.includes(attachLine)
      && bodyBack.split(attachLine).length === 2 && bodyBack.indexOf(attachLine) < bodyBack.indexOf("Cách phản hồi:"));
    // Xoá dòng mark + bỏ chọn Excel → Gửi qua SMTP bị chặn, không mở hộp xác nhận
    const withMark = await page.inputValue("#dm-body");
    await page.fill("#dm-body", withMark.split("\n").filter((l) => l.trim() !== mark).join("\n"));
    await page.uncheck("#dm-xlsx");
    await page.click("#dm-send");
    await page.waitForFunction(() => /không có danh sách tài khoản/.test(document.querySelector("#dm-msg").textContent));
    chk("Email rà soát: thiếu dòng mark + không đính kèm → #dm-msg báo lỗi, không mở hộp xác nhận",
      !(await page.$("#confirm-dialog[open]")));
    await page.fill("#dm-body", withMark);
    await page.check("#dm-xlsx");
    const [xdl] = await Promise.all([page.waitForEvent("download"), page.click("#dm-xlsx-dl")]);
    chk("Email rà soát: Tải xem trước → file .xlsx", xdl.suggestedFilename().endsWith(".xlsx"), xdl.suggestedFilename());
    await page.fill("#dm-body", (await page.inputValue("#dm-body")) + "\nGhi chú UI smoke");
    const sentBefore = await page.textContent("#rv-mail-table");
    chk("Email rà soát: ô 'Gửi thử tới' mặc định là email đăng nhập + có nút Gửi thử",
      (await page.inputValue("#dm-test")) === "phu.luong@hsc.com.vn",
      await page.inputValue("#dm-test"));
    await page.click("#dm-test-send");
    await page.waitForFunction(() => /Gửi thử không thành công|Chưa cấu hình|Đã gửi thử/.test(document.querySelector("#dm-msg").textContent));
    chk("Email rà soát: bấm Gửi thử → #dm-msg hiện thông báo, nút bật lại, bảng 'Đã gửi' không đổi",
      !(await page.$eval("#dm-test-send", (b) => b.disabled)) && (await page.textContent("#rv-mail-table")) === sentBefore,
      await page.textContent("#dm-msg"));
    const [dl] = await Promise.all([page.waitForEvent("download"), page.click("#dm-eml")]);
    const eml = require("fs").readFileSync(await dl.path(), "utf8");
    // .eml nay là multipart (kèm .xlsx): giải mã mọi khối base64 rồi tìm chữ trong phần text
    const decoded = eml.split(/\r?\n\r?\n/).map((blk) => (/^[A-Za-z0-9+/=\r\n]+$/.test(blk.trim()) ? Buffer.from(blk, "base64").toString("utf8") : blk)).join("\n");
    chk("Email rà soát: tải .eml thư nháp (X-Unsent) có nội dung đã sửa",
      dl.suggestedFilename().endsWith(".eml") && eml.includes("X-Unsent: 1") && decoded.includes("Ghi chú UI smoke"),
      dl.suggestedFilename());
    await page.waitForFunction(() => /tải \.eml/.test(document.querySelector("#rv-mail-table").textContent));
    chk("Email rà soát: bảng ghi lần tạo thư (cột Đã gửi), nút đổi thành 'Gửi lại'",
      (await page.textContent('#rv-mail-table [data-draft="rms research"]')).trim() === "Gửi lại");
    await page.evaluate(() => { window.location.hash = "block"; });
    await page.waitForSelector("#panel-block.is-active");
    chk("Đổi tab khi hộp soạn email đang mở → hộp thoại tự đóng", !(await page.$("#modal[open]")));
    await tab(page, "review");

    // Logo (Cài đặt › Giao diện): tải PNG lên, hiện ở thanh trên, rồi gỡ
    await tab(page, "settings");
    await page.click('#st-nav [data-st="general"]');
    await page.waitForSelector("#logo-pick", { state: "visible" });
    await page.reload();
    await page.waitForSelector("#panel-settings.is-active");
    chk("Cài đặt: tải lại trang → mở lại đúng nhóm vừa xem (Giao diện)", await visible(page, "#logo-pick"));
    const png = Buffer.concat([Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), Buffer.alloc(40)]);
    await page.setInputFiles("#logo-file", { name: "logo.png", mimeType: "image/png", buffer: png });
    await page.waitForFunction(() => !document.querySelector("#logo-save").disabled);
    await page.click("#logo-save");
    await page.waitForFunction(() => [...document.querySelectorAll(".js-brand-logo")].some((i) => !i.hidden && i.src));
    chk("tải logo → hiện ở giao diện", true);
    await page.click("#logo-remove");
    await confirmOk(page);
    await page.waitForFunction(() => [...document.querySelectorAll(".js-brand-logo")].every((i) => i.hidden));
    chk("gỡ logo → về biểu tượng mặc định", true);

    // Giao diện sáng/tối
    const before = await page.evaluate(() => document.documentElement.dataset.theme || "");
    await page.click("#theme-toggle");
    const after = await page.evaluate(() => document.documentElement.dataset.theme || "");
    chk("nút sáng/tối đổi theme", before !== after, `${before} → ${after}`);
    await page.reload();
    await page.waitForSelector("#theme-toggle");
    const kept = await page.evaluate(() => document.documentElement.dataset.theme || "");
    chk("tải lại trang → giữ chế độ sáng/tối vừa chọn", kept === after, `${after} → ${kept}`);
    await page.click("#theme-toggle");
    await page.reload();
    await page.waitForSelector("#theme-toggle");
    const back = await page.evaluate(() => document.documentElement.dataset.theme || "");
    chk("đổi lại rồi tải lại → vẫn nhớ lựa chọn mới nhất", back === before, `${before} → ${back}`);
    chk("không lỗi JS (luồng admin)", errors.length === 0, errors.join(" | "));
    await ctx.close();

    // ------------------------------------------------ router (deep link + Back)
    {
      const { ctx: cr, page: pr, errors: er } = await newPage(browser, { tok: admin });
      await pr.goto(B + "/#audit");
      await pr.waitForSelector('#panel-audit.is-active');
      await pr.waitForFunction(() => document.querySelectorAll("#a-table tbody tr td.mono").length > 0);
      chk("deep link #audit mở đúng tab và tải dữ liệu", true);
      await tab(pr, "groups");
      await pr.waitForSelector('#panel-groups.is-active');
      await pr.goBack();
      await pr.waitForSelector('#panel-audit.is-active');
      chk("nút Back quay lại tab trước", (await pr.getAttribute("#tab-audit", "aria-selected")) === "true");
      chk("không lỗi JS (router)", er.length === 0, er.join(" | "));
      await cr.close();
    }

    // ------------------------------------------------ deep link có tham số (#tab?k=v)
    {
      const fwList = await (await fetch(`${B}/api/firewalls`, { headers: { "X-Auth-Token": admin } })).json();
      const fwId = String(fwList[0].id);
      const { ctx: cd, page: pd, errors: ed } = await newPage(browser, { tok: admin });
      const chReq = [];
      pd.on("request", (r) => { if (/\/api\/changes\?/.test(r.url())) chReq.push(r.url()); });
      const vpnReq = [];
      pd.on("request", (r) => { if (/\/api\/vpn\/rules/.test(r.url())) vpnReq.push(r.url()); });
      const cval = (s) => pd.inputValue(s);

      await pd.goto(B + "/#changes?q=1.2.3.4");
      await pd.waitForSelector("#panel-changes.is-active");
      await pd.waitForFunction(() => document.querySelector("#c-q").value === "1.2.3.4");
      await pd.waitForTimeout(800);
      chk("deep link #changes?q=: #c-q đúng", (await cval("#c-q")) === "1.2.3.4");
      chk("deep link #changes?q=: đúng 1 request /api/changes có q=1.2.3.4",
        chReq.filter((u) => u.includes("q=1.2.3.4")).length === 1, `${chReq.length} request: ${chReq.join(" ")}`);
      chk("deep link #changes?q=: hộp lọc mở", await pd.$eval("#panel-changes details[data-filter-box]", (d) => d.open));

      await pd.goto(B + `/#changes?fw=${fwId}&type=drift`);
      await pd.waitForFunction(() => document.querySelector("#c-type").value === "drift");
      chk("deep link #changes?fw=&type=drift: hai select đúng", (await cval("#c-fw")) === fwId && (await cval("#c-type")) === "drift");

      ed.length = 0;
      await pd.goto(B + "/#changes?fw=999999&from=abc&zzz=1");
      await pd.waitForFunction(() => document.querySelector("#c-type").value === ""); // đang fw+drift: giá trị sai vẫn ĐẶT LẠI
      await pd.waitForTimeout(800);
      const badV = [await cval("#c-fw"), await cval("#c-type"), await cval("#c-from"), ed.length];
      chk("deep link giá trị xấu (fw không có, from=abc, khoá lạ) khi đang lọc → đặt lại về mặc định, không lỗi JS " + JSON.stringify(badV),
        badV[0] === "" && badV[1] === "" && badV[2] === "" && ed.length === 0, ed.join(" | "));

      vpnReq.length = 0;
      await pd.goto(B + "/#vpn?status=expired_enabled");
      await pd.waitForSelector("#panel-vpn.is-active");
      await pd.waitForSelector('#vr-cards [data-status="expired_enabled"][aria-pressed="true"]');
      await pd.waitForTimeout(800);
      chk("deep link #vpn?status=expired_enabled: chip active, đúng 1 request /api/vpn/rules", vpnReq.length === 1, `${vpnReq.length}`);

      await pd.goto(B + "/#vpn?status=bogus");
      await pd.waitForSelector("#vr-cards [data-status]");
      await pd.waitForFunction(() => document.querySelectorAll('#vr-cards [aria-pressed="true"]').length === 0);
      await pd.waitForTimeout(500);
      chk("#vpn?status=bogus sau khi đang lọc expired_enabled → không chip nào active",
        (await pd.$$('#vr-cards [data-status][aria-pressed="true"]')).length === 0);

      await pd.goto(B + `/#groups?fw=${fwId}&q=1.2`);
      await pd.waitForSelector("#panel-groups.is-active");
      await pd.waitForFunction(() => document.querySelector("#g-search").value === "1.2");
      chk("deep link #groups?fw=&q=: #g-fw, #g-search đúng", (await cval("#g-fw")) === fwId && (await cval("#g-search")) === "1.2");

      await pd.goto(B + "/#groups?fw=999999");
      await pd.waitForFunction(() => /Không tìm thấy firewall trong link/.test(document.querySelector("#toast").textContent));
      chk("#groups?fw=999999 → toast 'Không tìm thấy firewall trong link'", true);

      const xss = "<img src=x onerror=window.__x=1>";
      await pd.goto(B + "/#audit?q=" + encodeURIComponent(xss));
      await pd.waitForSelector("#panel-audit.is-active");
      await pd.waitForFunction((v) => document.querySelector("#a-search").value === v, xss);
      await pd.waitForTimeout(500);
      chk("deep link #audit?q=<img onerror>: ô chứa nguyên chuỗi, không chạy script",
        (await pd.evaluate(() => window.__x)) === undefined && (await pd.$$("#panel-audit img[src=x]")).length === 0);

      await pd.goto(B + "/#block?ip=1.2.3.4&reason=x");
      await pd.waitForSelector("#panel-block.is-active");
      await pd.waitForTimeout(500);
      chk("D9: #block?ip=&reason= bị bỏ qua (ô IP, lý do rỗng)", (await cval("#manual-ip")) === "" && (await cval("#block-reason")) === "");

      // bấm menu cùng tab giữ bộ lọc; Back giữa hai link khác tham số
      await pd.goto(B + "/#changes?q=x");
      await pd.waitForFunction(() => document.querySelector("#c-q").value === "x");
      await tab(pd, "changes");
      await pd.waitForTimeout(500);
      chk("bấm menu khi đang ở #changes?q=x → hash #changes, #c-q vẫn 'x'",
        (await pd.evaluate(() => location.hash)) === "#changes" && (await cval("#c-q")) === "x");
      await pd.goto(B + "/#changes?q=a");
      await pd.waitForFunction(() => document.querySelector("#c-q").value === "a");
      await pd.evaluate(() => { location.hash = "#changes?q=b"; });
      await pd.waitForFunction(() => document.querySelector("#c-q").value === "b");
      await pd.goBack();
      await pd.waitForTimeout(800);
      chk("Back giữa #changes?q=a và ?q=b → #c-q = a", (await cval("#c-q")) === "a", await cval("#c-q"));
      await pd.goto(B + "/#audit?q=1.2.3.4");
      await pd.waitForSelector("#panel-audit.is-active");
      await pd.click("#logout");
      await pd.waitForSelector("#login-screen:not(.hidden)");
      const hAfter = await pd.evaluate(() => location.hash);
      chk("Thoát thủ công khi đang ở #audit?q=… → location.hash rỗng", hAfter === "", hAfter);
      chk("không lỗi JS (deep link)", ed.length === 0, ed.join(" | "));
      await cd.close();
    }
    {
      // Tổng quan → bấm mục VPN hết hạn → #vpn?status=expired_enabled
      const { ctx: cq, page: pq, errors: eq } = await newPage(browser, { tok: admin });
      await pq.route("**/api/vpn/rules*", (r) => r.fulfill({ status: 200, contentType: "application/json",
        body: JSON.stringify({ summary: { expired_enabled: 2 }, total: 5, today: "2026-01-01", syncs: [], rules: [] }) }));
      await pq.goto(B + "/");
      await pq.waitForSelector("#ov-body .ov-issue");
      await pq.click('.ov-issue[data-go="#vpn?status=expired_enabled"]');
      await pq.waitForSelector('#panel-vpn.is-active #vr-cards [data-status="expired_enabled"][aria-pressed="true"]');
      chk("Tổng quan: bấm 'rule VPN hết hạn còn bật' → #vpn?status=expired_enabled, chip active",
        (await pq.evaluate(() => location.hash)) === "#vpn?status=expired_enabled");
      chk("không lỗi JS (Tổng quan → VPN)", eq.length === 0, eq.join(" | "));
      await cq.close();
    }
    {
      // giữ deep link qua SSO (mô phỏng: không gọi Microsoft)
      const run = async (stored) => {
        const ctx = await browser.newContext({ viewport: { width: 1440, height: 1000 } });
        await ctx.addInitScript((h) => sessionStorage.setItem("sb_return_hash", h), stored);
        const page = await ctx.newPage();
        const errs = [];
        page.on("pageerror", (e) => errs.push(e.message));
        await page.goto(B + "/#sso=" + admin);
        await page.waitForSelector("#app:not(.hidden)");
        await page.waitForTimeout(800);
        return { ctx, page, errs };
      };
      const g = await run("changes?q=9.9.9.9");
      await g.page.waitForSelector("#panel-changes.is-active");
      await g.page.waitForFunction(() => document.querySelector("#c-q").value === "9.9.9.9");
      chk("SSO: link đã lưu (sb_return_hash) được khôi phục → tab Lịch sử, #c-q = 9.9.9.9, khoá sessionStorage bị xoá",
        (await g.page.evaluate(() => sessionStorage.getItem("sb_return_hash"))) === null && g.errs.length === 0, g.errs.join(" | "));
      await g.ctx.close();
      const bad = await run("javascript:alert(1)");
      chk("SSO: sb_return_hash xấu → bị bỏ, vào tab mặc định (Tổng quan)",
        (await bad.page.evaluate(() => sessionStorage.getItem("sb_return_hash"))) === null
        && (await bad.page.isVisible("#panel-overview.is-active")) && !/javascript/.test(await bad.page.evaluate(() => location.hash)), bad.errs.join(" | "));
      await bad.ctx.close();
    }

    // ------------------------------------------------ trang Tổng quan
    {
      const { ctx: co, page: po, errors: eo } = await newPage(browser, { tok: admin });
      const gcCalls = [];
      po.on("request", (r) => { if (r.url().includes("/api/group-cache")) gcCalls.push(r.url()); });
      await po.goto(B + "/");
      await po.waitForSelector("#panel-overview.is-active .ov-grid");
      chk("Tổng quan: admin mở / không hash → vào Tổng quan", await visible(po, "#panel-overview"));
      chk("Tổng quan: có khối 'Cần xử lý' và ≥ 7 thẻ", (await po.textContent("#ov-body")).includes("Cần xử lý")
        && (await po.$$(".ov-card")).length >= 7, (await po.$$(".ov-card")).length);
      await po.click('.ov-card[data-go="vpn"]');
      await po.waitForSelector("#panel-vpn.is-active");
      chk("Tổng quan: bấm thẻ VPN → mở tab VPN", true);
      await po.goBack();
      await po.waitForSelector("#panel-overview.is-active");
      chk("Tổng quan: Back từ VPN → về lại Tổng quan", true);
      await po.goto(B + "/#zzz");
      await po.waitForSelector("#panel-overview.is-active");
      chk("Tổng quan: hash không hợp lệ → Tổng quan (admin)", true);
      // không gọi chồng: 2 lần bấm Làm mới liên tiếp → chỉ thêm 1 lần gọi
      await po.waitForSelector("#ov-body .ov-grid");
      await po.waitForFunction(() => !document.querySelector("#ov-refresh").disabled);
      const n0 = gcCalls.length;
      await po.evaluate(() => { const b = document.querySelector("#ov-refresh"); b.click(); b.click(); });
      await po.waitForFunction(() => !document.querySelector("#ov-refresh").disabled);
      chk("Tổng quan: bấm Làm mới 2 lần nhanh → /api/group-cache chỉ gọi thêm 1 lần", gcCalls.length === n0 + 1, `${gcCalls.length - n0}`);
      chk("không lỗi JS (Tổng quan)", eo.length === 0, eo.join(" | "));
      await co.close();
    }
    {
      // có vấn đề: dữ liệu giả chỉ ở khối này
      const { ctx: cp, page: pp, errors: ep } = await newPage(browser, { tok: admin });
      const json = (body) => (r) => r.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(body) });
      await pp.route("**/api/vpn/rules*", json({ summary: { expired_enabled: 2 }, total: 5, today: "2026-01-01",
        syncs: [{ status: "error", firewall: "FW<b>X</b>", error: "lỗi <b>đậm</b>" }], rules: [] }));
      await pp.route("**/api/autoblock/status", json({ enabled: true, auto_enabled: true, pending: 3, hourly_limit: 20 }));
      await pp.route(/\/api\/changes\?.*type=drift/, json({ totals: { drift: 1 }, items: [] }));
      await pp.goto(B + "/");
      await pp.waitForSelector("#ov-body .ov-issue");
      const lv = await pp.$$eval(".ov-issue", (xs) => xs.map((x) => (x.classList.contains("ov-issue--err") ? "err" : "warn")));
      chk("Tổng quan: có vấn đề → mục .ov-issue--err đứng trước mọi .ov-issue--warn",
        lv.includes("err") && lv.includes("warn") && lv.lastIndexOf("err") < lv.indexOf("warn"), lv.join(","));
      chk("Tổng quan: có vấn đề → không hiện 'Không có việc cần xử lý'", !(await pp.textContent("#ov-body")).includes("Không có việc cần xử lý"));
      chk("Tổng quan: chuỗi lỗi chứa <b> hiện dạng chữ, không thành thẻ HTML",
        (await pp.$$(".ov-issue b")).length === 0 && (await pp.textContent(".ov-issues")).includes("<b>đậm</b>"));
      chk("không lỗi JS (Tổng quan có vấn đề)", ep.length === 0, ep.join(" | "));
      await cp.close();
    }
    {
      // công tắc khẩn cấp tắt (enabled && !auto_enabled) → cảnh báo, thẻ không ghi "Chưa bật đọc Teams"
      const { ctx: cs, page: ps } = await newPage(browser, { tok: admin });
      await ps.route("**/api/autoblock/status", (r) => r.fulfill({ status: 200, contentType: "application/json",
        body: JSON.stringify({ enabled: true, auto_enabled: false, pending: 0, hourly_limit: 20 }) }));
      await ps.goto(B + "/");
      await ps.waitForSelector("#ov-body .ov-grid");
      chk("Tổng quan: công tắc khẩn cấp tắt → mục cảnh báo 'Công tắc khẩn cấp đang TẮT'",
        (await ps.$$eval(".ov-issue--warn", (xs) => xs.some((x) => x.textContent.includes("Công tắc khẩn cấp đang TẮT")))));
      chk("Tổng quan: thẻ Tự động chặn không ghi 'Chưa bật đọc Teams'",
        !(await ps.textContent('.ov-card[data-go="autoblock"]')).includes("Chưa bật đọc Teams"));
      await cs.close();
    }
    {
      // phản hồi không phải JSON (trang đăng nhập HTML) → thẻ VPN báo lỗi, trang vẫn render
      const { ctx: ch, page: ph } = await newPage(browser, { tok: admin });
      await ph.route("**/api/vpn/rules*", (r) => r.fulfill({ status: 200, contentType: "text/html", body: "<html>login</html>" }));
      await ph.goto(B + "/");
      await ph.waitForSelector("#ov-body .ov-grid");
      const cards = await ph.$$eval(".ov-card", (xs) => xs.map((x) => [x.dataset.go, x.textContent.includes("Không đọc được")]));
      chk("Tổng quan: /api/vpn/rules trả HTML → thẻ VPN báo 'Không đọc được'", cards.find((c) => c[0] === "vpn")?.[1] === true);
      chk("Tổng quan: các thẻ khác vẫn hiện, khối 'Cần xử lý' vẫn render, không kẹt 'Đang tải…'",
        cards.length >= 7 && cards.filter((c) => c[1]).length === 1
        && (await ph.textContent("#ov-body")).includes("Cần xử lý") && !(await ph.textContent("#ov-body")).includes("Đang tải…"), JSON.stringify(cards));
      await ch.close();
    }
    {
      // một API lỗi 500 → chỉ thẻ đó báo lỗi
      const { ctx: cf, page: pf } = await newPage(browser, { tok: admin });
      await pf.route("**/api/review/campaigns*", (r) => r.fulfill({ status: 500, contentType: "application/json", body: JSON.stringify({ detail: "boom" }) }));
      await pf.goto(B + "/");
      await pf.waitForSelector("#ov-body .ov-grid");
      const cards = await pf.$$eval(".ov-card", (xs) => xs.map((x) => [x.dataset.go, x.textContent.includes("Không đọc được")]));
      chk("Tổng quan: /api/review/campaigns lỗi 500 → thẻ Rà soát báo 'Không đọc được'", cards.find((c) => c[0] === "review")?.[1] === true);
      chk("Tổng quan: các thẻ khác vẫn hiện bình thường", cards.length >= 7 && cards.filter((c) => c[1]).length === 1, JSON.stringify(cards));
      await cf.close();
    }

    // ------------------------------------------------ viewer
    {
      const viewer0 = await token("xem@hsc.com.vn");
      const { ctx: cv, page: pv, errors: ev } = await newPage(browser, { tok: viewer0 });
      const outbox = [];
      pv.on("request", (r) => { if (r.url().includes("/api/notify/outbox")) outbox.push(r.url()); });
      await pv.goto(B + "/");
      await pv.waitForSelector("#panel-block.is-active");
      chk("Tổng quan: Readonly mở / không hash → Chặn nhanh", true);
      await pv.evaluate(() => { window.location.hash = "overview"; });
      await pv.waitForSelector("#panel-overview.is-active .ov-grid");
      chk("Tổng quan: Readonly không thấy thẻ Email", (await pv.$$('.ov-card[data-go="settings"]')).length === 0);
      chk("Tổng quan: Readonly không gọi /api/notify/outbox", outbox.length === 0, outbox.join(","));
      chk("không lỗi JS (Tổng quan Readonly)", ev.length === 0, ev.join(" | "));
      await cv.close();
    }
    {
      const viewer = await token("xem@hsc.com.vn");
      const { ctx: c2, page: p2, errors: e2 } = await newPage(browser, { tok: viewer });
      await p2.goto(B + "/");
      await p2.waitForSelector("#app:not(.hidden)");
      chk("viewer không thấy tab Người dùng", !(await visible(p2, "#tab-users")));
      await p2.goto(B + "/#users");
      await p2.waitForSelector("#app:not(.hidden)");
      await p2.waitForSelector("#panel-block.is-active");
      chk("viewer mở #users → về tab Chặn nhanh", !(await visible(p2, "#panel-users")));
      chk("viewer không bấm được Chặn ngay", await p2.isDisabled("#do-block")
        && /Chỉ xem/.test(await p2.textContent("#block-hint")));
      chk("viewer: banner Chỉ xem ở đầu Chặn nhanh, ô dán bị khóa", await visible(p2, "#block-ro") && await p2.isDisabled("#paste-text"));
      await tab(p2, "vpn");
      await p2.waitForSelector("#panel-vpn.is-active");
      chk("viewer xem được tab VPN nhưng không có nút Đồng bộ", !(await visible(p2, "#v-sync")));
      chk("viewer không thấy tab Cài đặt", !(await visible(p2, "#tab-settings")));
      chk("viewer không thấy tab Đồng bộ group", !(await visible(p2, "#tab-groupsync")));
      await tab(p2, "reports");
      await p2.waitForSelector("#rp-cards .status-card");
      chk("viewer xem được Báo cáo nhưng không có form gửi email", !(await visible(p2, "#rp-mail")));
      await tab(p2, "autoblock");
      await p2.waitForSelector("#ab-cards .ab-seg");
      chk("viewer xem tab Tự động chặn nhưng không có nút Tắt khẩn cấp / Approve / Gỡ chặn",
        !(await visible(p2, "#ab-off")) && !(await p2.$("#ab-pending [data-approve]")) && !(await p2.$("[data-unblock]")));
      chk("viewer không thấy nút Kiểm tra tất cả / Đồng bộ lịch sử / form firewall",
        !(await visible(p2, "#test-all")) && !(await visible(p2, "#c-sync")) && !(await visible(p2, "#fw-form")));
      chk("không lỗi JS (viewer)", e2.length === 0, e2.join(" | "));
      await c2.close();
    }

    // ------------------------------------------------ vai trò Rà soát (đại diện team)
    if (process.env.REVIEWER_TOKEN) {
      const { ctx: c4, page: p4, errors: e4 } = await newPage(browser, { tok: process.env.REVIEWER_TOKEN });
      await p4.goto(B + "/");
      await p4.waitForSelector("#app:not(.hidden)");
      await p4.waitForSelector("#panel-review.is-active");
      const tabs = await p4.$$eval(".tab", (ts) => ts.filter((t) => !t.classList.contains("hidden")).map((t) => t.dataset.tab));
      chk("reviewer chỉ thấy tab Rà soát", JSON.stringify(tabs) === '["review"]', JSON.stringify(tabs));
      chk("reviewer không thấy phần quản lý đợt", !(await visible(p4, "#rv-admin")));
      await p4.waitForSelector("#rv-list .rv-item");
      const n0 = (await p4.$$("#rv-list .rv-item")).length;
      chk("reviewer thấy mục của team mình (RMS RESEARCH)", n0 === 3, n0);
      await p4.click("#rv-list .rv-item [data-dec='keep']");
      await p4.waitForFunction((n) => document.querySelectorAll("#rv-list .rv-item").length === n - 1, n0);
      await p4.waitForFunction(() => /1\/3/.test(document.querySelector("#rv-progress").textContent));
      chk("reviewer: Còn cần → tiến độ cập nhật", true);
      await p4.goto(B + "/#vpn?status=expired_enabled");
      await p4.reload();
      await p4.waitForSelector("#panel-review.is-active");
      chk("reviewer mở #vpn?status=… → vẫn chỉ tab Rà soát",
        JSON.stringify(await p4.$$eval(".tab", (ts) => ts.filter((t) => !t.classList.contains("hidden")).map((t) => t.dataset.tab))) === '["review"]'
        && !(await visible(p4, "#panel-vpn")));
      chk("không lỗi JS (reviewer)", e4.length === 0, e4.join(" | "));
      await c4.close();
    }

    // ------------------------------------------------ cửa server room (mock BioStar)
    {
      // thay đổi liên quan cửa cần quản trị viên đích danh (có trong danh sách người dùng)
      const made = await fetch(B + "/api/users", { method: "POST", headers: { "X-Auth-Token": admin, "Content-Type": "application/json" },
        body: JSON.stringify({ username: "phu.luong@hsc.com.vn", auth_type: "microsoft", is_admin: true }) });
      chk("cửa: tạo quản trị viên đích danh", made.ok, made.status);
      const { ctx: c5, page: p5, errors: e5 } = await newPage(browser, { tok: admin });
      await p5.goto(B + "/#doors");
      await p5.waitForSelector("#panel-doors.is-active");
      await p5.waitForSelector("#dr-list .empty");
      chk("cửa: admin chưa có quyền không có nút mở bấm được",
        (await p5.$$('#dr-list [data-act="unlock"]:not([disabled])')).length === 0);
      chk("cửa: trang cửa không còn form cấu hình", (await p5.$$("#panel-doors #dr-form")).length === 0);
      await tab(p5, "settings");
      await p5.click('#st-nav [data-st="doors"]');
      await p5.waitForFunction(() => /Chưa có mật khẩu/.test(document.querySelector("#dr-pass").placeholder));
      const httpUi = async () => [await p5.isVisible("#dr-http-warn"), await p5.isDisabled("#dr-tls")].join();
      await p5.fill("#dr-url", "https://10.0.0.1");
      chk("cửa: https → không cảnh báo http, ô TLS bật", (await httpUi()) === "false,false");
      await p5.uncheck("#dr-tls");
      await p5.fill("#dr-url", " HTTP://10.0.0.1");
      chk("cửa: http → cảnh báo http thay cảnh báo TLS, ô TLS tắt", (await httpUi()) === "true,true"
        && !(await p5.isVisible("#dr-tls-warn")) && !(await p5.isChecked("#dr-tls")));
      await p5.fill("#dr-url", "https://10.0.0.1");
      chk("cửa: về https → cảnh báo TLS hiện lại", (await httpUi()) === "false,false" && (await p5.isVisible("#dr-tls-warn")));
      await p5.check("#dr-tls");
      await p5.fill("#dr-url", "http://127.0.0.1:4470/_biostar");
      await p5.fill("#dr-user", "srb-door");
      await p5.fill("#dr-pass", "door-pass");
      await p5.check("#dr-enabled");
      const pick = '#dr-doors select[data-k="door_id"]';
      const num = '#dr-doors input[data-k="door_id"]';
      const doorName = '#dr-doors [data-k="name"]';
      await p5.click("#dr-test"); // chưa lưu: kiểm tra bằng giá trị đang nhập
      await p5.waitForSelector(pick);
      chk("cửa: kiểm tra trước khi lưu → tự thêm dòng có select tên cửa, ẩn gợi ý",
        (await p5.textContent(pick)).includes("Cửa 11 (ID 11)") && !(await p5.isVisible("#dr-door-hint"))
        && /Chọn cửa ở Danh sách cửa/.test(await p5.textContent("#dr-cfg-msg")));
      await p5.selectOption(pick, "11");
      chk("cửa: chọn cửa → tự điền tên", (await p5.inputValue(doorName)) === "Cửa 11");
      await p5.selectOption(pick, "");
      chk("cửa: bỏ chọn → xoá tên đã tự điền", (await p5.inputValue(doorName)) === "");
      await p5.fill(doorName, "Tên riêng");
      await p5.selectOption(pick, "11");
      chk("cửa: chọn lại không ghi đè tên tự gõ", (await p5.inputValue(doorName)) === "Tên riêng");
      await p5.fill("#dr-user", "srb-door2");
      chk("cửa: đổi tài khoản → về ô số giữ giá trị, hiện gợi ý",
        (await p5.inputValue(num)) === "11" && (await p5.isVisible("#dr-door-hint")));
      await p5.fill("#dr-user", "srb-door");
      const mockSet = (fail) => fetch("http://127.0.0.1:4470/_biostar/_set", { method: "POST",
        headers: { "Content-Type": "application/json" }, body: JSON.stringify({ fail }) });
      await mockSet({ doors: { sleep: 1 } });
      await p5.click("#dr-test");
      await p5.fill("#dr-url", "http://10.0.0.1");
      await p5.waitForSelector("#dr-test:not([disabled])");
      chk("cửa: kết quả về sau khi đổi địa chỉ → không dùng danh sách", (await p5.$$(pick)).length === 0
        && /đã đổi trong lúc kiểm tra/.test(await p5.textContent("#dr-cfg-msg")));
      await mockSet({});
      await p5.fill("#dr-url", "http://127.0.0.1:4470/_biostar/"); // dấu / cuối: lưu xong vẫn giữ danh sách
      await p5.click("#dr-test");
      await p5.waitForSelector(pick);
      await p5.fill('#dr-doors [data-k="site"]', "Site A");
      await p5.fill(doorName, "Cửa 1");
      await p5.click("#dr-save");
      await p5.waitForFunction(() => /Đã lưu/.test(document.querySelector("#dr-cfg-msg").textContent));
      chk("cửa: lưu xong vẫn giữ select", (await p5.inputValue(pick)) === "11");
      await p5.click("#dr-add");
      chk("cửa: dòng thêm sau cũng là select", (await p5.$$(pick)).length === 2);
      await p5.click("#dr-doors .door-row:last-child [data-del]");
      await p5.reload();
      await tab(p5, "settings");
      await p5.click('#st-nav [data-st="doors"]');
      await p5.waitForSelector("#dr-doors .door-row");
      chk("cửa: tải lại form với địa chỉ http → vẫn cảnh báo, ô TLS tắt", (await httpUi()) === "true,true");
      await tab(p5, "doors");
      await p5.waitForSelector("#dr-list [data-door] .door__chips");
      chk("cửa: chưa cấp quyền → nút Mở cửa tắt kèm lý do", await p5.isDisabled('[data-act="unlock"]')
        && /chưa được cấp quyền/.test(await p5.textContent('[data-f="hint"]')));

      await tab(p5, "users");
      await p5.waitForSelector("#u-table tbody tr [data-uact]");
      await p5.locator("#u-table tbody tr", { hasText: "phu.luong@hsc.com.vn" }).locator('[data-uact="edit"]').click();
      await p5.check("#u-door");
      await p5.click('#u-form button[type="submit"]');
      await p5.waitForFunction(() => /phu\.luong@hsc\.com\.vn[\s\S]*Mở cửa/.test(document.querySelector("#u-table").textContent));
      chk("người dùng: cấp quyền mở cửa → hiện chip", true);

      await tab(p5, "doors");
      await p5.waitForFunction(() => /ít nhất 5 ký tự/.test(document.querySelector('#dr-list [data-f="hint"]')?.textContent || ""));
      await p5.fill("#dr-list textarea", "  abcd  ");
      chk("cửa: lý do chưa đủ 5 ký tự → nút Mở cửa tắt", await p5.isDisabled('[data-act="unlock"]'));
      await p5.fill("#dr-list textarea", "Đối tác vào thay ổ cứng, ticket INC-1");
      chk("cửa: lý do đủ → nút Mở cửa bật", !(await p5.isDisabled('[data-act="unlock"]')));
      await p5.click("#dr-reload");
      await p5.waitForTimeout(800);
      chk("cửa: làm mới không mất chữ đang gõ", /INC-1/.test(await p5.inputValue("#dr-list textarea")));
      await p5.click('[data-act="unlock"]');
      await confirmOk(p5);
      await p5.waitForSelector('#dr-list [data-f="result"].alert--ok');
      await p5.waitForSelector("#dr-list .door__held");
      chk("cửa: mở → hiện đang mở kèm lý do, ô lý do được xoá", /INC-1/.test(await p5.textContent(".door__held"))
        && (await p5.inputValue("#dr-list textarea")) === "");
      if (process.env.DOOR_SHOT) await p5.screenshot({ path: process.env.DOOR_SHOT, fullPage: true });
      {
        const { ctx: c6, page: p6, errors: e6 } = await newPage(browser, { tok: admin, viewport: { width: 390, height: 844 } });
        await p6.goto(B + "/#doors");
        await p6.waitForSelector("#dr-list .door__held");
        if (process.env.DOOR_SHOT_M) await p6.screenshot({ path: process.env.DOOR_SHOT_M, fullPage: true });
        await tab(p6, "settings");
        await p6.click('#st-nav [data-st="doors"]');
        await p6.waitForSelector("#dr-doors .door-row");
        const overflow = await p6.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
        chk("Cài đặt › Cửa server room 390px không cuộn ngang", overflow <= 1, `lố ${overflow}px`);
        chk("không lỗi JS (cửa, điện thoại)", e6.length === 0, e6.join(" | "));
        await c6.close();
      }
      await p5.click('[data-act="release"]');
      await p5.waitForSelector("#confirm-dialog[open]");
      chk("cửa: đóng → hộp xác nhận nhắc khép cánh cửa", /khép cánh cửa/.test(await p5.textContent("#confirm-body")));
      await confirmOk(p5);
      await p5.waitForSelector("#dr-list .door__held", { state: "detached" });
      chk("cửa: đóng → hết trạng thái đang mở", true);
      const key = await p5.getAttribute("#dr-list [data-door]", "data-door");
      await p5.click("#panel-doors [data-filter-box] > summary").catch(() => {});
      if (!(await p5.isVisible("#dr-door"))) await p5.click("#panel-doors [data-filter-box] > summary");
      await p5.selectOption("#dr-door", key);
      await p5.waitForFunction(() => document.querySelectorAll("#dr-table tbody tr").length === 2);
      chk("cửa: nhật ký có hai dòng (mở, đóng)", /Đóng cửa[\s\S]*Mở cửa/.test(await p5.textContent("#dr-table tbody")));
      await p5.click("#dr-verify");
      await p5.waitForSelector("#dr-verify-msg.alert--ok");

      chk("cửa: không đang mở → không có nút ghi nhận tại chỗ", !(await p5.isVisible('[data-act="mark-closed"]')));
      await p5.fill("#dr-list textarea", "Đối tác vào lần hai");
      await p5.click('[data-act="unlock"]');
      await confirmOk(p5);
      await p5.waitForSelector("#dr-list .door__held");
      await p5.waitForSelector('[data-act="mark-closed"]:visible');
      chk("cửa: chưa nhập lý do → nút ghi nhận tắt", await p5.isDisabled('[data-act="mark-closed"]'));
      await p5.fill("#dr-list textarea", "Bảo vệ đã kiểm tra, cửa đã khép");
      // đã đóng tại chỗ (BioStar không còn báo chốt mở)
      await fetch("http://127.0.0.1:4470/_biostar/_set", { method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ doors: { 11: { unlocked: false } } }) });
      await p5.click('[data-act="mark-closed"]');
      await p5.waitForSelector("#confirm-dialog[open]");
      chk("cửa: hộp xác nhận nói rõ app không gửi lệnh", /không gửi lệnh/.test(await p5.textContent("#confirm-body")));
      await confirmOk(p5);
      await p5.waitForSelector("#dr-list .door__held", { state: "detached" });
      await p5.waitForFunction(() => /Ghi nhận đã đóng tại chỗ/.test(document.querySelector("#dr-table tbody").textContent));
      chk("cửa: ghi nhận đã đóng tại chỗ → hết đang mở, có trong nhật ký", true);
      chk("không lỗi JS (cửa)", e5.length === 0, e5.join(" | "));
      await c5.close();
    }

    // ------------------------------------------------ điện thoại
    {
      const { ctx: c3, page: p3, errors: e3 } = await newPage(browser, { tok: admin, viewport: { width: 390, height: 844 } });
      await p3.goto(B + "/");
      await p3.waitForSelector("#app:not(.hidden)");
      for (const t of ["overview", "block", "groups", "firewalls", "changes", "audit", "reports", "vpn", "review", "autoblock", "groupsync", "settings", "users", "doors"]) {
        await tab(p3, t);
        await p3.waitForTimeout(250);
        const overflow = await p3.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
        chk(`điện thoại 390px: tab ${t} không cuộn ngang`, overflow <= 1, `lố ${overflow}px`);
      }
      chk("không lỗi JS (điện thoại)", e3.length === 0, e3.join(" | "));
      await c3.close();
    }
  } catch (ex) {
    chk("kịch bản chạy hết không lỗi", false, String(ex && ex.stack || ex).split("\n").slice(0, 3).join(" "));
  } finally {
    await browser.close();
  }
  console.log("FAILS:", fails);
  process.exit(fails ? 1 : 0);
})();

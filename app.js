/* ============================================================
  企业财务单据智能审核与风险识别系统 V1.0
  修复清单：
  [1] 审计缓存：auditCache Map 避免 O(n²) 重复计算
  [2] 发票重复校验排除自身：filter 时跳过当前 voucher.id
  [3] 科目匹配用精确分割比对：tokens.some() 替代 includes
  [4] XSS 防护：escapeHtml() 对用户输入做 HTML 转义
  [5] 风险等级取最高：移除 finalLevel 与 findings[0] 的冲突
  [6] 图表仅在仪表盘绘制：drawCharts 加 currentView 判断
  [7] 除零保护：drawEfficiencyChart 中 max 为 0 时直接返回
  [8] 恢复样例加 confirm 确认
  [9] Toast 操作反馈
  [10] 兼容性 polyfill：structuredClone / crypto.randomUUID
  [11] 删除死代码 rolePowerList / roleName
  [12] 版本号 V1.0
  [13] 依据问题清单强化字段、规则、复核、留痕和导入记录
  ============================================================ */

const KEY = "finance-audit-engine-v10-formal";
const SESSION_KEY = "finance-audit-engine-session";
const CREDENTIALS_KEY = "finance-audit-engine-credentials";

function auditHash(text) {
  var h = 0, s = String(text || "");
  for (var i = 0; i < s.length; i++) h = ((h << 5) - h + s.charCodeAt(i)) | 0;
  return "H" + Math.abs(h).toString(16).toUpperCase().padStart(8, "0").slice(0, 8);
}

function auditLog(time, role, object, action, beforeState, afterState) {
  var operator = role === "系统" ? "system" : "当前用户";
  var device = "本机浏览器 / 127.0.0.1";
  var base = [time, operator, role, object, beforeState || "-", afterState || action, device].join("|");
  return [time, operator, role, object, beforeState || "-", afterState || action, device, auditHash(base)];
}

// ==================== 兼容性 polyfill ====================
if (typeof structuredClone !== "function") {
  window.structuredClone = function (obj) { return JSON.parse(JSON.stringify(obj)); };
}
function genUUID() {
  if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") return crypto.randomUUID();
  return "xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx".replace(/[xy]/g, function (c) {
    var r = Math.random() * 16 | 0, v = c === "x" ? r : (r & 0x3 | 0x8);
    return v.toString(16);
  });
}

// ==================== XSS 防护 ====================
function escapeHtml(str) {
  if (str == null) return "";
  return String(str).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");
}

// ==================== Toast ====================
function toast(msg, type) {
  type = type || "info";
  var el = document.createElement("div");
  el.className = "toast toast-" + type;
  el.textContent = msg;
  el.style.cssText = "position:fixed;top:18px;right:18px;z-index:9999;padding:10px 22px;border-radius:8px;font-size:13px;color:#fff;animation:toastIn .3s ease;box-shadow:0 6px 20px rgba(0,0,0,.15);";
  el.style.background = type === "success" ? "#17866f" : type === "error" ? "#b83e4d" : "#2457a6";
  document.body.appendChild(el);
  setTimeout(function () { el.style.opacity = "0"; el.style.transition = "opacity .4s"; }, 2200);
  setTimeout(function () { if (el.parentNode) el.parentNode.removeChild(el); }, 2800);
}

function getCredentials() {
  try {
    return JSON.parse(localStorage.getItem(CREDENTIALS_KEY)) || null;
  } catch (e) {
    return null;
  }
}

function setCredentials(account, password) {
  safeLocalSet(CREDENTIALS_KEY, JSON.stringify({
    account: String(account || ""),
    password: String(password || ""),
    createdAt: now()
  }));
}

function getSavedHours(autoCount) {
  return (Math.round((Number(autoCount) || 0) * 8 / 60 * 10) / 10) + "h";
}

function openDetailDrawer(id) {
  if (id) currentFocusId = id;
  renderDecision(currentFocusId);
  if ($("detailDrawer")) $("detailDrawer").classList.add("open");
}

function closeDetailDrawer() {
  if ($("detailDrawer")) $("detailDrawer").classList.remove("open");
}

// ==================== 种子数据 ====================
var seed = {
  role: "财务主管",
  vouchers: [
    { id: "v1", code: "BX202606101", applicant: "陈晓", department: "销售部", type: "差旅费", amount: 3680, budget: 5000, invoice: "INV202606101", invoiceStatus: "已查验一致", approvalStatus: "已审批", payee: "北京华旅商务服务有限公司", contractNo: "HT202606101", subject: "销售费用-差旅费", attachment: "完整", attachmentItems: "发票、审批单、行程单", summary: "北京客户拜访差旅费", decision: "系统建议通过" },
    { id: "v2", code: "BX202606102", applicant: "刘洋", department: "销售部", type: "业务招待费", amount: 15600, budget: 9000, invoice: "INV202606102", invoiceStatus: "未查验", approvalStatus: "审批缺失", payee: "深圳市新悦餐饮管理有限公司", contractNo: "HT202606102", subject: "管理费用-业务招待费", attachment: "缺少审批单", attachmentItems: "发票、业务说明", summary: "重点客户商务接待费用", decision: "待复核" },
    { id: "v3", code: "BX202606103", applicant: "周宁", department: "研发中心", type: "固定资产采购", amount: 9200, budget: 15000, invoice: "INV202606103", invoiceStatus: "已查验一致", approvalStatus: "已审批", payee: "广州恒测仪器有限公司", contractNo: "HT202606103", subject: "管理费用-办公费", attachment: "缺少验收单", attachmentItems: "发票、合同", summary: "采购研发测试仪器", decision: "待复核" },
    { id: "v4", code: "BX202606104", applicant: "何佳", department: "行政部", type: "办公费", amount: 860, budget: 2000, invoice: "INV202606104", invoiceStatus: "已查验一致", approvalStatus: "已审批", payee: "深圳市文具优选有限公司", contractNo: "无", subject: "管理费用-办公费", attachment: "完整", attachmentItems: "发票、采购清单", summary: "部门办公用品采购", decision: "系统建议通过" },
    { id: "v5", code: "BX202606105", applicant: "王强", department: "销售部", type: "差旅费", amount: 3680, budget: 5000, invoice: "INV202606101", invoiceStatus: "查验异常", approvalStatus: "已审批", payee: "北京华旅商务服务有限公司", contractNo: "HT202606105", subject: "销售费用-差旅费", attachment: "完整", attachmentItems: "发票、审批单", summary: "疑似重复发票报销", decision: "待复核" },
    { id: "v6", code: "BX202606106", applicant: "孙悦", department: "人力资源部", type: "培训费", amount: 2400, budget: 8000, invoice: "INV202606106", invoiceStatus: "已查验一致", approvalStatus: "已审批", payee: "深圳市智学培训中心", contractNo: "HT202606106", subject: "管理费用-职工教育经费", attachment: "完整", attachmentItems: "发票、培训通知、签到表", summary: "新员工合规培训", decision: "系统建议通过" },
    { id: "v7", code: "BX202606107", applicant: "赵敏", department: "市场部", type: "业务招待费", amount: 6800, budget: 12000, invoice: "INV202606107", invoiceStatus: "已查验一致", approvalStatus: "待审批", payee: "上海明宴餐饮有限公司", contractNo: "无", subject: "销售费用-业务招待费", attachment: "缺少审批单", attachmentItems: "发票、接待说明", summary: "渠道客户接待费用", decision: "待复核" },
    { id: "v8", code: "BX202606108", applicant: "林晨", department: "财务部", type: "办公费", amount: 1260, budget: 5000, invoice: "INV202606108", invoiceStatus: "已查验一致", approvalStatus: "已审批", payee: "深圳市云启科技有限公司", contractNo: "HT202606108", subject: "管理费用-办公费", attachment: "完整", attachmentItems: "发票、采购清单、入库单", summary: "打印耗材采购", decision: "系统建议通过" },
    { id: "v9", code: "BX202606109", applicant: "郭磊", department: "工程部", type: "固定资产采购", amount: 4800, budget: 6000, invoice: "INV202606109", invoiceStatus: "未查验", approvalStatus: "已审批", payee: "东莞市联创设备有限公司", contractNo: "HT202606109", subject: "固定资产", attachment: "完整", attachmentItems: "发票、合同、验收单", summary: "设备配件采购", decision: "待复核" }
  ],
  rules: [
    { id: "R001", name: "预算余额校验", condition: "申请金额 > 预算余额", level: "高", priority: 100, enabled: "true", source: "费用预算控制制度4.1.3", action: "退回说明或提交预算调整" },
    { id: "R002", name: "发票重复校验", condition: "发票号码重复", level: "高", priority: 95, enabled: "true", source: "差旅费报销管理办法4.2.1", action: "暂停付款并人工复核" },
    { id: "R003", name: "业务招待费大额审批", condition: "业务招待费金额 >= 10000元", level: "中", priority: 80, enabled: "true", source: "业务招待费管理办法2.3.4", action: "补充接待对象和审批记录" },
    { id: "R004", name: "固定资产确认标准", condition: "固定资产采购金额 >= 5000元", level: "中", priority: 78, enabled: "true", source: "固定资产管理制度2.1.1", action: "转固定资产流程并补充验收单" },
    { id: "R005", name: "附件完整性校验", condition: "缺少发票、审批单或验收单", level: "中", priority: 76, enabled: "true", source: "费用报销附件规范1.4.2", action: "退回补充附件" },
    { id: "R006", name: "费用类型与科目匹配", condition: "费用类型与建议科目不一致", level: "低", priority: 55, enabled: "true", source: "企业会计准则应用指引", action: "财务审核员复核科目" },
    { id: "R007", name: "发票查验状态校验", condition: "发票未查验或查验异常", level: "高", priority: 90, enabled: "true", source: "发票合规查验规范3.1.1", action: "暂停入账，完成发票查验后再提交" },
    { id: "R008", name: "审批状态校验", condition: "审批缺失或待审批", level: "中", priority: 72, enabled: "true", source: "费用报销审批管理办法2.1.3", action: "退回补充审批记录" }
  ],
  knowledge: [
    { title: "差旅费报销管理办法", clause: "4.2.1", rule: "R002", scene: "差旅、住宿、发票", content: "同一发票号码不得重复报销；发现重复时应暂停付款并提交财务复核。" },
    { title: "业务招待费管理办法", clause: "2.3.4", rule: "R003", scene: "招待费、接待对象、审批", content: "业务招待费应说明接待对象、业务事项、参与人数和审批记录，不得拆分报销。" },
    { title: "固定资产管理制度", clause: "2.1.1", rule: "R004", scene: "资产采购、入账、验收", content: "单位价值5000元及以上且使用期限超过一年的有形资产，应作为固定资产管理。" },
    { title: "费用预算控制制度", clause: "4.1.3", rule: "R001", scene: "预算、超预算、复核", content: "费用报销金额超过预算余额时，应触发预算预警并提交财务主管复核。" },
    { title: "费用报销附件规范", clause: "1.4.2", rule: "R005", scene: "发票、审批单、验收单", content: "费用报销应上传合法发票、审批单及必要业务证明，资产采购还应提供验收单。" },
    { title: "发票合规查验规范", clause: "3.1.1", rule: "R007", scene: "发票查验、真伪校验", content: "费用入账前应完成发票状态查验，查验异常或未查验不得直接通过。" }
  ],
  subjects: [
    ["差旅费", "销售费用-差旅费 / 管理费用-差旅费", "按申请人部门和出差用途确认"],
    ["业务招待费", "销售费用-业务招待费 / 管理费用-业务招待费", "需接待对象、业务事项和审批记录"],
    ["办公费", "管理费用-办公费", "日常办公用品及低值消耗"],
    ["培训费", "管理费用-职工教育经费", "员工培训相关支出"],
    ["固定资产采购", "固定资产", "金额和使用期限达到固定资产确认标准"]
  ],
  importHistory: [],
  logs: [auditLog("2026-06-09 11:30", "财务主管", "系统", "初始化样例数据", "空", "已加载单据、规则、制度依据")]
};

// ==================== 状态管理 ====================
var state = loadState();
var currentView = "dashboard";
var currentFocusId = "";
var riskFilter = "全部";
var keyword = "";
var knowledgeKeyword = "";
var lastImportPreview = [];
var auditCache = new Map();           // [FIX-1] 审计结果缓存
var reviewPage = 1;                   // 分页页码
var pageSize = 15;                    // 每页条数

function safeLocalSet(key, value) {
  try {
    localStorage.setItem(key, value);
    return true;
  } catch (e) {
    toast("本地缓存空间不足或不可写，请先导出数据并清除演示缓存", "error");
    return false;
  }
}

function loadState() { try { return JSON.parse(localStorage.getItem(KEY)) || structuredClone(seed); } catch (e) { return structuredClone(seed); } }
function save(action, object, result, beforeState) {
  if (!object) object = "系统";
  if (!result) result = "已完成";
  if (!beforeState) beforeState = "-";
  if (!state.importHistory) state.importHistory = [];
  if (!state.logs) state.logs = [];
  if (action) state.logs.unshift(auditLog(now(), state.role, object, action, beforeState, result));
  auditCache.clear();
  safeLocalSet(KEY, JSON.stringify(state));
  render();
}
function $(id) { return document.getElementById(id); }
function now() { var d = new Date(), p = function (n) { return String(n).padStart(2, "0"); }; return d.getFullYear() + "-" + p(d.getMonth() + 1) + "-" + p(d.getDate()) + " " + p(d.getHours()) + ":" + p(d.getMinutes()); }
function money(v) { return Number(v || 0).toLocaleString("zh-CN", { minimumFractionDigits: 2, maximumFractionDigits: 2 }); }

// ==================== 审核引擎 ====================
function expectedSubject(type) {
  var row = state.subjects.find(function (item) { return item[0] === type; });
  return row ? row[1] : "";
}

// [FIX-3] 科目精确匹配：拆分为 tokens 后逐一比对
function isSubjectMismatch(voucherType, voucherSubject) {
  var expected = expectedSubject(voucherType);
  if (!expected) return false;  // 无匹配行，不触发
  var tokens = expected.split("/").map(function (t) { return t.trim(); });
  return !tokens.some(function (t) { return t === voucherSubject; });
}

// [FIX-2] 发票重复校验：排除当前单据自身
function hasDuplicateInvoice(voucher) {
  return state.vouchers.some(function (item) {
    return item.id !== voucher.id && item.invoice === voucher.invoice;
  });
}

function ruleFinding(id, reason) {
  var rule = state.rules.find(function (item) { return item.id === id; });
  if (!rule) return { id: id, level: "中", reason: reason, source: "规则库已调整", action: "请管理员确认规则配置" };
  if (String(rule.enabled) === "false") return null;
  return { id: id, level: rule.level, reason: reason, source: rule.source, action: rule.action };
}

// [FIX-1] 带缓存的核心审核函数
function auditVoucher(voucher) {
  if (auditCache.has(voucher.id)) return auditCache.get(voucher.id);
  var findings = [];
  function addFinding(f) { if (f) findings.push(f); }
  if (+voucher.amount > +voucher.budget) addFinding(ruleFinding("R001", "申请金额超过预算余额"));
  if (hasDuplicateInvoice(voucher)) addFinding(ruleFinding("R002", "发票号码已在其他单据中出现"));
  if (voucher.type === "业务招待费" && +voucher.amount >= 10000) addFinding(ruleFinding("R003", "业务招待费金额较高"));
  if (voucher.type === "固定资产采购" && +voucher.amount >= 5000) addFinding(ruleFinding("R004", "达到固定资产确认标准"));
  if (String(voucher.attachment).indexOf("缺少") !== -1) addFinding(ruleFinding("R005", voucher.attachment));
  if (isSubjectMismatch(voucher.type, voucher.subject)) addFinding(ruleFinding("R006", "费用类型与会计科目可能不匹配"));
  if (["未查验", "查验异常"].indexOf(voucher.invoiceStatus) !== -1) addFinding(ruleFinding("R007", "发票状态为" + voucher.invoiceStatus));
  if (["待审批", "审批缺失"].indexOf(voucher.approvalStatus) !== -1) addFinding(ruleFinding("R008", "审批状态为" + voucher.approvalStatus));
  findings.sort(function (a, b) { return (Number((state.rules.find(function (r) { return r.id === b.id; }) || {}).priority || 0)) - (Number((state.rules.find(function (r) { return r.id === a.id; }) || {}).priority || 0)); });
  if (!findings.length) findings.push({ id: "-", level: "无", reason: "未触发审核风险规则", source: "系统无风险判定", action: "建议自动通过" });
  // [FIX-5] 风险等级直接取 findings 中最高级别
  var level = "无";
  if (findings.some(function (f) { return f.level === "高"; })) level = "高";
  else if (findings.some(function (f) { return f.level === "中"; })) level = "中";
  else if (findings.some(function (f) { return f.level === "低"; })) level = "低";
  var conclusion = level === "无" ? "建议自动通过" : level === "低" ? "建议自动校验后通过" : level === "中" ? "建议财务审核员复核" : "建议退回或提交财务主管复核";
  var result = { level: level, findings: findings, conclusion: conclusion };
  auditCache.set(voucher.id, result);
  return result;
}

// ==================== 渲染 ====================
function render() {
  var rs = $("roleSelect"); if (rs) rs.value = state.role;
  renderRoleScope();
  renderDashboard();
  renderReview();
  renderRisks();
  renderRules();
  renderKnowledge();
  renderDecision();
  renderLogs();
  renderImportHistory();
  renderImportPreview();
  // [FIX-6] 仅在仪表盘页面绘制图表
  if (currentView === "dashboard") drawCharts();
  if (currentView === "risk") drawRiskTrendChart();
}

function renderRoleScope() {
  if (!$("roleScope")) return;
  var scope = {
    "财务主管": "全部单据、规则维护、复核处理",
    "财务审核员": "单据审核、退回补充、审核意见",
    "报销申请人": "单据录入、查看本人状态",
    "内审人员": "风险中心、制度依据、审计留痕",
    "系统管理员": "规则配置、导入管理、日志查看"
  };
  $("roleScope").textContent = "当前权限：" + (scope[state.role] || "全部");
  var allowed = {
    "财务主管": ["dashboard", "review", "risk", "rules", "knowledge", "decision", "auditTrail", "intake"],
    "财务审核员": ["dashboard", "intake", "review", "risk", "knowledge", "decision"],
    "报销申请人": ["dashboard", "intake", "review"],
    "内审人员": ["dashboard", "risk", "knowledge", "auditTrail"],
    "系统管理员": ["dashboard", "rules", "knowledge", "auditTrail", "intake", "review"]
  }[state.role] || [];
  document.querySelectorAll(".nav").forEach(function (btn) {
    var ok = allowed.indexOf(btn.dataset.view) !== -1;
    btn.disabled = !ok;
    btn.title = ok ? "" : "当前角色无权限访问";
  });
}

function renderDashboard() {
  var audits = state.vouchers.map(auditVoucher);
  var auto = audits.filter(function (a) { return ["无", "低"].indexOf(a.level) !== -1; }).length;
  var noRisk = audits.filter(function (a) { return a.level === "无"; }).length;
  var manual = audits.filter(function (a) { return ["高", "中"].indexOf(a.level) !== -1; }).length;
  var high = audits.filter(function (a) { return a.level === "高"; }).length;
  var returned = state.vouchers.filter(function (v) { return String(v.decision || "").indexOf("退回") !== -1; }).length;
  $("mPending").textContent = state.vouchers.length;
  $("mPass").textContent = noRisk;
  $("mManual").textContent = manual;
  if ($("mHigh")) $("mHigh").textContent = high;
  if ($("mReturned")) $("mReturned").textContent = returned;
  $("mSaved").textContent = getSavedHours(auto);
  $("autoRate").textContent = Math.round(auto / Math.max(state.vouchers.length, 1) * 100) + "%";

  // [FIX-4] HTML 转义
  var items = state.vouchers.filter(function (v) { var a = auditVoucher(v); return ["高", "中"].indexOf(a.level) !== -1; }).slice(0, 4);
  $("todoList").innerHTML = items.length ? items.map(function (item) {
    var a = auditVoucher(item);
    return "<div><strong>" + escapeHtml(item.code) + "｜" + escapeHtml(item.type) + "｜" + money(item.amount) + "</strong><span>" + escapeHtml(a.level) + "风险 · " + escapeHtml(a.conclusion) + "</span></div>";
  }).join("") : "<div><strong>暂无待复核单据</strong><span>当前样本均可自动通过</span></div>";
}

function getTrendRows() {
  var level = $("trendLevelFilter") ? $("trendLevelFilter").value : "全部";
  var dept = $("trendDeptFilter") ? $("trendDeptFilter").value : "全部";
  return state.vouchers.map(function (voucher, index) {
    return { voucher: voucher, audit: auditVoucher(voucher), month: 5 - (index % 6) };
  }).filter(function (row) {
    return (dept === "全部" || row.voucher.department === dept) && (level === "全部" || row.audit.level === level);
  });
}

function renderReview() {
  var all = state.vouchers.filter(function (item) {
    var a = auditVoucher(item);
    var text = item.code + item.applicant + item.department + item.type + item.invoice + item.subject + a.findings.map(function (f) { return f.id + f.reason; }).join("");
    return (riskFilter === "全部" || a.level === riskFilter) && (!keyword || text.indexOf(keyword) !== -1);
  });
  // 分页
  var totalPages = Math.ceil(all.length / pageSize) || 1;
  if (reviewPage > totalPages) reviewPage = totalPages;
  var pageItems = all.slice((reviewPage - 1) * pageSize, reviewPage * pageSize);

  $("reviewTable").innerHTML = pageItems.length ? pageItems.map(function (item) {
    var a = auditVoucher(item);
    return "<tr>" +
      "<td>" + escapeHtml(item.code) + "</td>" +
      "<td>" + escapeHtml(item.applicant) + "</td>" +
      "<td>" + escapeHtml(item.type) + "</td>" +
      "<td>" + money(item.amount) + "</td>" +
      "<td>" + escapeHtml(item.decision || "待审核") + "</td>" +
      "<td class=\"" + riskClass(a.level) + "\">" + escapeHtml(a.level) + "</td>" +
      "<td>" + escapeHtml(a.conclusion) + "</td>" +
      "<td>" + a.findings.map(function (f) { return escapeHtml(f.id); }).join("、") + "</td>" +
      "<td><button data-focus=\"" + escapeHtml(item.id) + "\">查看意见</button><button data-detail=\"" + escapeHtml(item.id) + "\">单据详情</button></td>" +
      "</tr>";
  }).join("") : "<tr><td colspan=\"9\">未找到符合条件的单据。</td></tr>";
  // 分页控件
  var pag = $("reviewPagination");
  if (pag) {
    pag.innerHTML = "<span style=\"font-size:12px;color:#687484\">共" + all.length + "条，第" + reviewPage + "/" + totalPages + "页</span>" +
      " <button class=\"secondary\" data-rev-page=\"prev\" " + (reviewPage <= 1 ? "disabled" : "") + " style=\"min-height:28px;padding:2px 10px;font-size:12px\">上一页</button>" +
      " <button class=\"secondary\" data-rev-page=\"next\" " + (reviewPage >= totalPages ? "disabled" : "") + " style=\"min-height:28px;padding:2px 10px;font-size:12px\">下一页</button>";
  }
}

function renderRisks() {
  var items = [];
  var categories = { "预算风险": 0, "发票风险": 0, "审批风险": 0, "附件风险": 0, "科目风险": 0, "资产风险": 0 };
  state.vouchers.forEach(function (voucher) {
    var a = auditVoucher(voucher);
    a.findings.filter(function (f) { return ["高", "中"].indexOf(f.level) !== -1; }).forEach(function (f) {
      items.push({ voucher: voucher, finding: f, level: f.level });
      var text = f.id + f.reason + f.source;
      if (/预算|R001/.test(text)) categories["预算风险"]++;
      else if (/发票|查验|R002|R007/.test(text)) categories["发票风险"]++;
      else if (/审批|R008/.test(text)) categories["审批风险"]++;
      else if (/附件|验收|R005/.test(text)) categories["附件风险"]++;
      else if (/科目|R006/.test(text)) categories["科目风险"]++;
      else if (/固定资产|资产|R004/.test(text)) categories["资产风险"]++;
    });
  });
  var high = items.filter(function (x) { return x.level === "高"; }).length;
  var mid = items.filter(function (x) { return x.level === "中"; }).length;
  $("riskSummaryStrip").innerHTML = "<div><strong>" + high + "</strong><span>高风险事项</span></div>" +
    "<div><strong>" + mid + "</strong><span>中风险事项</span></div>" +
    "<div><strong>" + items.length + "</strong><span>异常事项合计</span></div>";
  $("riskList").innerHTML = items.length ? items.map(function (item) {
    return "<div class=\"risk-card " + (item.level === "高" ? "high" : "") + "\">" +
      "<strong class=\"" + riskClass(item.level) + "\">" + escapeHtml(item.level) + "风险</strong>" +
      "<span><b>" + escapeHtml(item.voucher.code) + "｜" + escapeHtml(item.voucher.type) + "</b><br>" +
      escapeHtml(item.finding.reason) + "<br>依据：" + escapeHtml(item.finding.source) +
      "<br>建议：" + escapeHtml(item.finding.action) + "</span></div>";
  }).join("") : "<div class=\"risk-card low\"><strong class=\"risk-none\">无风险</strong><span>当前无中高风险事项。</span></div>";
  if ($("riskCategoryList")) {
    $("riskCategoryList").innerHTML = Object.keys(categories).map(function (key) {
      return "<div><strong>" + key + "</strong><span>" + categories[key] + "项</span></div>";
    }).join("");
  }
  drawRiskTrendChart();
}

function renderRules() {
  $("ruleTotal").textContent = state.rules.length;
  $("ruleHigh").textContent = state.rules.filter(function (r) { return r.level === "高" && String(r.enabled) !== "false"; }).length;
  $("ruleAuto").textContent = state.rules.filter(function (r) { return r.level === "低" && String(r.enabled) !== "false"; }).length;
  $("ruleTable").innerHTML = state.rules.slice().sort(function (a, b) { return Number(b.priority || 0) - Number(a.priority || 0); }).map(function (rule) {
    var enabled = String(rule.enabled) === "false" ? "停用" : "启用";
    return "<tr><td>" + escapeHtml(rule.id) + "</td><td>" + escapeHtml(rule.name) + "</td><td>" + enabled + "</td><td>" + escapeHtml(rule.priority || "-") + "</td><td>" + escapeHtml(rule.condition) + "</td>" +
      "<td>" + escapeHtml(rule.level) + "</td><td>" + escapeHtml(rule.source) + "</td><td>" + escapeHtml(rule.action) + "</td>" +
      "<td><button data-toggle-rule=\"" + escapeHtml(rule.id) + "\">" + (enabled === "启用" ? "停用" : "启用") + "</button><button data-delete-rule=\"" + escapeHtml(rule.id) + "\">删除</button></td></tr>";
  }).join("");
}

function renderKnowledge() {
  var rows = state.knowledge.filter(function (item) {
    var text = item.title + item.clause + (item.rule || "") + item.scene + item.content;
    return !knowledgeKeyword || text.indexOf(knowledgeKeyword) !== -1;
  });
  $("knowledgeTable").innerHTML = rows.map(function (item) {
    return "<tr><td>" + escapeHtml(item.title) + "</td><td>" + escapeHtml(item.clause) + "</td><td>" + escapeHtml(item.rule || "-") + "</td><td>" + escapeHtml(item.scene) + "</td><td>" + escapeHtml(item.content) + "</td></tr>";
  }).join("") || "<tr><td colspan=\"5\">未找到匹配制度。</td></tr>";
  $("subjectTable").innerHTML = state.subjects.map(function (item) {
    return "<tr><td>" + escapeHtml(item[0]) + "</td><td>" + escapeHtml(item[1]) + "</td><td>" + escapeHtml(item[2]) + "</td></tr>";
  }).join("");
}

function renderDecision(focusId) {
  if (!focusId) focusId = currentFocusId;
  var queue = state.vouchers.filter(function (item) { return ["高", "中"].indexOf(auditVoucher(item).level) !== -1; });
  $("decisionTable").innerHTML = queue.length ? queue.map(function (item) {
    var a = auditVoucher(item);
    return "<tr><td>" + escapeHtml(item.code) + "</td><td>" + escapeHtml(a.level) + "风险</td>" +
      "<td>" + escapeHtml(item.decision || "待审核") + "</td><td>" + escapeHtml(a.conclusion) + "</td>" +
      "<td><button data-accept=\"" + escapeHtml(item.id) + "\">通过</button><button data-return=\"" + escapeHtml(item.id) + "\">退回补充</button><button data-review=\"" + escapeHtml(item.id) + "\">提交复核</button></td></tr>";
  }).join("") : "<tr><td colspan=\"5\">当前无待人工复核单据。</td></tr>";

  var focus = focusId ? state.vouchers.find(function (item) { return item.id === focusId; }) : queue[0];
  currentFocusId = focus ? focus.id : "";
  if (!focus) {
    $("opinionBox").innerHTML = "当前无待人工复核单据。";
    if ($("voucherDetail")) $("voucherDetail").innerHTML = "<div class=\"hint-box\">当前无可用的单据详情。</div>";
    return;
  }
  var a = auditVoucher(focus);
  if ($("voucherDetail")) {
    $("voucherDetail").innerHTML =
      "<div class=\"panel-head\"><h3>单据详情</h3><span>完整字段、附件和规则命中</span></div>" +
      "<div class=\"detail-grid\">" +
      "<div><strong>单据编号</strong><span>" + escapeHtml(focus.code) + "</span></div>" +
      "<div><strong>申请人</strong><span>" + escapeHtml(focus.applicant) + "</span></div>" +
      "<div><strong>部门</strong><span>" + escapeHtml(focus.department) + "</span></div>" +
      "<div><strong>金额</strong><span>" + money(focus.amount) + "</span></div>" +
      "<div><strong>预算余额</strong><span>" + money(focus.budget) + "</span></div>" +
      "<div><strong>发票状态</strong><span>" + escapeHtml(focus.invoiceStatus || "未填写") + "</span></div>" +
      "<div><strong>审批状态</strong><span>" + escapeHtml(focus.approvalStatus || "未填写") + "</span></div>" +
      "<div><strong>付款对象</strong><span>" + escapeHtml(focus.payee || "-") + "</span></div>" +
      "<div><strong>合同编号</strong><span>" + escapeHtml(focus.contractNo || "-") + "</span></div>" +
      "<div><strong>附件清单</strong><span>" + escapeHtml(focus.attachmentItems || focus.attachment || "-") + "</span></div>" +
      "<div><strong>风险等级</strong><span class=\"" + riskClass(a.level) + "\">" + escapeHtml(a.level) + "</span></div>" +
      "<div><strong>系统结论</strong><span>" + escapeHtml(a.conclusion) + "</span></div>" +
      "</div>";
  }
  var tpl = $("opinionTemplate") ? $("opinionTemplate").value : "复核";
  var tail = tpl === "通过" ? "经核验未发现需退回事项，可进入后续付款或归档流程。" : tpl === "退回" ? "请申请人补充缺失资料或重新提交审批后再发起审核。" : "请财务人员结合附件、预算、发票和业务真实性进行最终确认。";
  $("opinionBox").innerHTML =
    "<strong>" + escapeHtml(focus.code) + " 自动审核意见</strong>" +
    "<p>系统识别该单据风险等级为 <b>" + escapeHtml(a.level) + "</b>，审核结论为：" + escapeHtml(a.conclusion) + "。</p>" +
    "<p>触发规则：" + a.findings.map(function (f) { return escapeHtml(f.id) + "（" + escapeHtml(f.reason) + "）"; }).join("；") + "。</p>" +
    "<p>制度依据：" + a.findings.map(function (f) { return escapeHtml(f.source); }).join("；") + "。</p>" +
    "<p>建议意见：" + escapeHtml(a.findings[0].action) + "。" + escapeHtml(tail) + "</p>";
}

function renderLogs() {
  $("logTable").innerHTML = state.logs.map(function (row) {
    if (row.length < 8) row = auditLog(row[0] || now(), row[1] || "系统", row[2] || "系统", row[3] || "历史操作", "-", row[4] || "已完成");
    return "<tr><td>" + escapeHtml(row[0]) + "</td><td>" + escapeHtml(row[1]) + "</td><td>" + escapeHtml(row[2]) + "</td><td>" + escapeHtml(row[3]) + "</td><td>" + escapeHtml(row[4]) + "</td><td>" + escapeHtml(row[5]) + "</td><td>" + escapeHtml(row[6]) + "</td><td>" + escapeHtml(row[7]) + "</td></tr>";
  }).join("");
}

function renderImportHistory() {
  if (!$("importHistory")) return;
  var list = (state.importHistory || []).slice(0, 6);
  $("importHistory").innerHTML = list.length ? list.map(function (item) {
    return "<div><strong>" + escapeHtml(item.time) + " · " + escapeHtml(item.file) + "</strong><span>" + escapeHtml(item.note) + "</span></div>";
  }).join("") : "<div><strong>暂无导入记录</strong><span>上传 CSV 后会自动记录</span></div>";
}

function renderImportPreview() {
  if (!$("importPreview")) return;
  $("importPreview").innerHTML = lastImportPreview.length ? lastImportPreview.map(function (item) {
    return "<div><strong>" + escapeHtml(item.title) + "</strong><span>" + escapeHtml(item.message) + "</span></div>";
  }).join("") : "<div><strong>暂无预览</strong><span>选择 CSV 后显示前3行和错误行提示。</span></div>";
}

function riskClass(level) {
  return level === "高" ? "risk-high" : level === "中" ? "risk-mid" : level === "无" ? "risk-none" : "risk-low";
}

// ==================== 图表（仅仪表盘） ====================
function drawCharts() {
  drawRiskChart();
  drawEfficiencyChart();
}

function setupCanvas(id) {
  var canvas = $(id);
  if (!canvas) return null;
  var ratio = window.devicePixelRatio || 1;
  var rect = canvas.getBoundingClientRect();
  if (rect.width < 10) return null;  // 元素不可见，跳过
  canvas.width = Math.max(320, rect.width) * ratio;
  canvas.height = 280 * ratio;
  var ctx = canvas.getContext("2d");
  ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
  ctx.clearRect(0, 0, rect.width, 280);
  return { ctx: ctx, width: rect.width, height: 280 };
}

function drawRiskChart() {
  var canvas = setupCanvas("riskChart");
  if (!canvas) return;
  var ctx = canvas.ctx, width = canvas.width;
  var audits = state.vouchers.map(auditVoucher);
  var values = ["高", "中", "低", "无"].map(function (level) { return audits.filter(function (a) { return a.level === level; }).length; });
  var colors = ["#b83e4d", "#bf7628", "#2457a6", "#17866f"];
  var labels = ["高风险", "中风险", "低风险", "无风险"];
  var total = values.reduce(function (s, v) { return s + v; }, 0) || 1;
  var start = -Math.PI / 2;
  // 饼图
  values.forEach(function (value, i) {
    var angle = value / total * Math.PI * 2;
    ctx.beginPath();
    ctx.moveTo(width / 2, 108);
    ctx.arc(width / 2, 108, 82, start, start + angle);
    ctx.closePath();
    ctx.fillStyle = colors[i];
    ctx.fill();
    start += angle;
  });
  // 图例 + 百分比
  ctx.font = "13px Microsoft YaHei";
  labels.forEach(function (label, i) {
    ctx.fillStyle = colors[i];
    ctx.fillRect(24, 212 + i * 20, 12, 12);
    ctx.fillStyle = "#1f2933";
    ctx.fillText(label + " " + values[i] + "张 (" + (values[i] / total * 100).toFixed(0) + "%)", 44, 223 + i * 20);
  });
}

function drawEfficiencyChart() {
  var canvas = setupCanvas("efficiencyChart");
  if (!canvas) return;
  var ctx = canvas.ctx, width = canvas.width, height = canvas.height;
  var total = state.vouchers.length;
  if (total === 0) { ctx.font = "14px Microsoft YaHei"; ctx.fillStyle = "#687484"; ctx.textAlign = "center"; ctx.fillText("暂无数据", width / 2, height / 2); return; }
  var auto = state.vouchers.filter(function (v) { return ["无", "低"].indexOf(auditVoucher(v).level) !== -1; }).length;
  var manualMinutes = total * 8;
  var smartMinutes = auto * 1 + (total - auto) * 4;
  var data = [["人工逐张审核", manualMinutes, "#bf7628"], ["智能预审后复核", smartMinutes, "#2457a6"]];
  var max = Math.max(manualMinutes, smartMinutes) * 1.25 || 1;
  ctx.font = "13px Microsoft YaHei";
  data.forEach(function (item, i) {
    var barW = Math.min(110, width / 5);
    var x = width * (i + 1) / 3 - barW / 2;
    var barH = item[1] / max * 176;
    ctx.fillStyle = item[2];
    ctx.fillRect(x, height - 52 - barH, barW, barH);
    ctx.fillStyle = "#1f2933";
    ctx.textAlign = "center";
    ctx.fillText(item[1] + "分钟", x + barW / 2, height - 62 - barH);
    ctx.fillText(item[0], x + barW / 2, height - 24);
  });
  // 节省时间标签
  ctx.fillStyle = "#17866f";
  ctx.font = "12px Microsoft YaHei";
  ctx.textAlign = "center";
  ctx.fillText("节省 " + (manualMinutes - smartMinutes) + " 分钟 (" + (manualMinutes > 0 ? Math.round((manualMinutes - smartMinutes) / manualMinutes * 100) : 0) + "%)", width / 2, height - 8);
}

function drawRiskTrendChart() {
  var canvas = setupCanvas("riskTrendChart");
  if (!canvas) return;
  var ctx = canvas.ctx, width = canvas.width, height = canvas.height;
  var months = ["1月", "2月", "3月", "4月", "5月", "6月"];
  var rows = getTrendRows();
  var high = months.map(function (_, i) {
    return rows.filter(function (row) { return row.month === i && row.audit.level === "高"; }).length;
  });
  var mid = months.map(function (_, i) {
    return rows.filter(function (row) { return row.month === i && row.audit.level === "中"; }).length;
  });
  var low = months.map(function (_, i) {
    return rows.filter(function (row) { return row.month === i && ["低", "无"].indexOf(row.audit.level) !== -1; }).length;
  });
  var max = Math.max.apply(null, high.concat(mid).concat(low).concat([1]));
  ctx.font = "12px Microsoft YaHei";
  ctx.strokeStyle = "#dce4ec";
  ctx.beginPath();
  ctx.moveTo(36, 24);
  ctx.lineTo(36, height - 42);
  ctx.lineTo(width - 18, height - 42);
  ctx.stroke();
  function drawLine(values, color, label, yLabel) {
    ctx.beginPath();
    values.forEach(function (value, i) {
      var x = 52 + i * ((width - 90) / (values.length - 1));
      var y = height - 42 - (value / max) * (height - 78);
      if (i === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
      ctx.fillStyle = color;
      ctx.fillRect(x - 3, y - 3, 6, 6);
    });
    ctx.strokeStyle = color;
    ctx.lineWidth = 2;
    ctx.stroke();
    ctx.fillStyle = color;
    ctx.fillText(label, width - 96, yLabel);
  }
  drawLine(high, "#b83e4d", "高风险", 24);
  drawLine(mid, "#bf7628", "中风险", 42);
  drawLine(low, "#17866f", "低/无风险", 60);
  ctx.fillStyle = "#687484";
  months.forEach(function (m, i) {
    var x = 52 + i * ((width - 90) / (months.length - 1));
    ctx.fillText(m, x - 10, height - 20);
  });
}

// ==================== 视图导航 ====================
function goView(viewId) {
  var targetButton = document.querySelector("[data-view=\"" + viewId + "\"]");
  if (targetButton && targetButton.disabled) {
    toast("当前角色无权限访问该模块", "error");
    return;
  }
  document.querySelectorAll(".nav").forEach(function (btn) { btn.classList.remove("active"); });
  document.querySelectorAll(".view").forEach(function (v) { v.classList.remove("active"); });
  var button = document.querySelector("[data-view=\"" + viewId + "\"]");
  if (button) button.classList.add("active");
  $(viewId).classList.add("active");
  currentView = viewId;
  $("pageTitle").textContent = button ? button.textContent : "审核工作台";
  render();
}

// ==================== 数据导出 ====================
function exportCSV() {
  var rows = state.vouchers.map(function (item) {
    var a = auditVoucher(item);
    return [item.code, item.applicant, item.department, item.type, item.amount, item.budget, item.invoice, item.invoiceStatus || "", item.approvalStatus || "", item.subject, item.attachment, item.attachmentItems || "", item.decision || "", a.level, a.conclusion].join(",");
  });
  var header = "单据编号,申请人,部门,费用类型,金额,预算,发票号码,发票查验,审批状态,科目,附件状态,附件清单,当前状态,风险等级,审核结论";
  var csv = "\uFEFF" + header + "\n" + rows.join("\n");
  var blob = new Blob([csv], { type: "text/csv;charset=utf-8" });
  var url = URL.createObjectURL(blob);
  var a = document.createElement("a");
  a.href = url; a.download = "审核台账_" + now().replace(/[:\s]/g, "") + ".csv";
  a.click(); URL.revokeObjectURL(url);
  toast("审核台账已导出", "success");
}

function exportAuditReport() {
  var lines = [];
  lines.push("企业财务单据智能审核与风险识别系统 V1.0");
  lines.push("自动审核判定依据报告");
  lines.push("生成时间：" + now());
  lines.push("报告校验码：" + auditHash(now() + state.vouchers.length + state.logs.length));
  lines.push("");
  lines.push("一、风险分级口径");
  lines.push("高风险：超预算、重复发票、发票查验异常。");
  lines.push("中风险：审批缺失、附件缺失、大额招待费、固定资产验收缺失。");
  lines.push("低风险：科目匹配或字段填报存在轻微疑点。");
  lines.push("无风险：未触发审核规则。");
  lines.push("");
  lines.push("二、单据判定明细");
  state.vouchers.forEach(function (item, index) {
    var a = auditVoucher(item);
    lines.push((index + 1) + ". 单据编号：" + item.code);
    lines.push("申请人：" + item.applicant + "；部门：" + item.department + "；费用类型：" + item.type + "；金额：" + money(item.amount));
    lines.push("发票查验：" + (item.invoiceStatus || "-") + "；审批状态：" + (item.approvalStatus || "-") + "；附件：" + (item.attachmentItems || item.attachment || "-"));
    lines.push("风险等级：" + a.level + "；审核结论：" + a.conclusion);
    lines.push("触发规则：" + a.findings.map(function (f) { return f.id + "（" + f.reason + "）"; }).join("；"));
    lines.push("制度依据：" + a.findings.map(function (f) { return f.source; }).join("；"));
    lines.push("处理建议：" + a.findings[0].action);
    lines.push("单据校验码：" + auditHash(item.code + a.level + a.conclusion + a.findings.map(function (f) { return f.id; }).join(",")));
    lines.push("");
  });
  var blob = new Blob(["\uFEFF" + lines.join("\n")], { type: "text/plain;charset=utf-8" });
  var url = URL.createObjectURL(blob);
  var link = document.createElement("a");
  link.href = url;
  link.download = "自动审核判定依据报告_" + now().replace(/[:\s]/g, "") + ".txt";
  link.click();
  URL.revokeObjectURL(url);
  save("导出判定依据报告", "审核台账", "已生成带校验码的判定报告");
  toast("判定依据报告已导出", "success");
}

// ==================== CSV 导入 ====================
function bindDrop() {
  var zone = $("dropZone"), input = $("csvFile");
  ["dragenter", "dragover"].forEach(function (evt) { zone.addEventListener(evt, function (e) { e.preventDefault(); zone.classList.add("drag"); }); });
  ["dragleave", "drop"].forEach(function (evt) { zone.addEventListener(evt, function (e) { e.preventDefault(); zone.classList.remove("drag"); }); });
  zone.addEventListener("drop", function (e) { Array.from(e.dataTransfer.files).forEach(importCsv); });
  input.addEventListener("change", function (e) { Array.from(e.target.files).forEach(importCsv); input.value = ""; });
}

function importCsv(file) {
  var reader = new FileReader();
  reader.onload = function () {
    var lines = String(reader.result).trim().split(/\r?\n/);
    if (lines.length < 2) { toast("CSV 文件至少需要标题行+数据行", "error"); return; }
    var errors = [];
    var rows = lines.slice(1).map(function (line, index) {
      var lineNo = index + 2;
      var cells = parseCsvLine(line).map(function (c) { return c.trim(); });
      if (cells.length < 13) {
        errors.push("第" + lineNo + "行字段不足，已跳过");
        return null;
      }
      if (!cells[0] || !cells[1]) {
        errors.push("第" + lineNo + "行单据编号或申请人缺失，已跳过");
        return null;
      }
      var amount = Number(cells[4]);
      var budget = Number(cells[5]);
      if (!Number.isFinite(amount) || amount < 0 || !Number.isFinite(budget) || budget < 0) {
        errors.push("第" + lineNo + "行金额或预算无效，已跳过");
        return null;
      }
      return {
        id: genUUID(),
        code: cells[0],
        applicant: cells[1],
        department: cells[2] || "未填报",
        type: cells[3] || "差旅费",
        amount: amount,
        budget: budget,
        invoice: cells[6] || "未填报",
        invoiceStatus: cells[7] || "未查验",
        approvalStatus: cells[8] || "待审批",
        subject: cells[9] || "管理费用-办公费",
        attachment: cells[10] || "完整",
        attachmentItems: cells[11] || "发票、审批单",
        summary: cells[12] || "导入单据",
        decision: "待审核"
      };
    }).filter(Boolean);
    if (rows.length === 0) { toast("未识别到有效数据行", "error"); return; }
    lastImportPreview = rows.slice(0, 3).map(function (row) {
      return { title: row.code + " · " + row.applicant + " · " + row.type, message: "金额" + row.amount + "，发票" + row.invoice + "，查验状态：" + row.invoiceStatus };
    });
    if (errors.length) lastImportPreview.push({ title: "字段校验提示", message: errors.slice(0, 3).join("；") });
    state.vouchers.unshift.apply(state.vouchers, rows);
    if (!state.importHistory) state.importHistory = [];
    state.importHistory.unshift({ time: now(), file: file.name, note: "新增" + rows.length + "张单据" });
    save("导入单据台账", file.name, "新增" + rows.length + "张单据");
    toast("成功导入 " + rows.length + " 张单据", "success");
  };
  reader.readAsText(file, "utf-8");
}

function parseCsvLine(line) {
  var cells = [];
  var current = "";
  var quoted = false;
  for (var i = 0; i < line.length; i++) {
    var ch = line[i];
    var next = line[i + 1];
    if (ch === '"' && quoted && next === '"') {
      current += '"';
      i++;
    } else if (ch === '"') {
      quoted = !quoted;
    } else if (ch === "," && !quoted) {
      cells.push(current);
      current = "";
    } else {
      current += ch;
    }
  }
  cells.push(current);
  return cells;
}

// ==================== 事件绑定 ====================
document.querySelectorAll(".nav").forEach(function (button) { button.addEventListener("click", function () { goView(button.dataset.view); }); });

$("loginForm").addEventListener("submit", function (event) {
  event.preventDefault();
  var loginData = Object.fromEntries(new FormData(event.currentTarget).entries());
  var credentials = getCredentials();
  if (!credentials) {
    toast("请先输入账号和密码，并点击初始化账号", "error");
    return;
  }
  if (loginData.account !== credentials.account || loginData.password !== credentials.password) {
    toast("账号或密码错误，请重新输入", "error");
    return;
  }
  state.role = loginData.role;
  safeLocalSet(SESSION_KEY, "active");
  $("loginScreen").classList.add("hidden");
  save("用户登录", state.role, "进入系统");
  toast("欢迎，" + state.role, "success");
});

$("initAccountBtn").addEventListener("click", function () {
  var loginData = Object.fromEntries(new FormData($("loginForm")).entries());
  if (!loginData.account || !loginData.password) {
    toast("请先填写账号和密码，再初始化账号", "error");
    return;
  }
  if (String(loginData.password).length < 6) {
    toast("密码建议不少于6位", "error");
    return;
  }
  setCredentials(loginData.account, loginData.password);
  toast("账号已初始化，可直接登录", "success");
});

$("roleSelect").addEventListener("change", function (event) {
  state.role = event.target.value;
  save("切换角色", "系统", state.role);
  toast("已切换为 " + state.role, "info");
});

$("backDashboard").addEventListener("click", function () { reviewPage = 1; goView("dashboard"); });

$("globalSearch").addEventListener("input", function (event) {
  keyword = event.target.value.trim();
  reviewPage = 1;
  renderReview();
});

$("riskFilter").addEventListener("change", function (event) {
  riskFilter = event.target.value;
  reviewPage = 1;
  renderReview();
});

$("knowledgeSearch").addEventListener("input", function (event) {
  knowledgeKeyword = event.target.value.trim();
  renderKnowledge();
});

$("opinionTemplate").addEventListener("change", function () {
  renderDecision(currentFocusId);
});

if ($("trendLevelFilter")) $("trendLevelFilter").addEventListener("change", drawRiskTrendChart);
if ($("trendDeptFilter")) $("trendDeptFilter").addEventListener("change", drawRiskTrendChart);
if ($("closeDetail")) $("closeDetail").addEventListener("click", closeDetailDrawer);
if ($("detailDrawer")) $("detailDrawer").addEventListener("click", function (event) {
  if (event.target === $("detailDrawer")) closeDetailDrawer();
});

$("downloadTemplate").addEventListener("click", function () {
  var csv = "\uFEFF单据编号,申请人,部门,费用类型,金额,预算,发票号码,发票查验,审批状态,科目,附件状态,附件清单,摘要\n" +
    "BX202606200,李明,市场部,差旅费,2800,5000,INV202606200,已查验一致,已审批,销售费用-差旅费,完整,发票、审批单、行程单,客户拜访差旅费";
  var blob = new Blob([csv], { type: "text/csv;charset=utf-8" });
  var url = URL.createObjectURL(blob);
  var a = document.createElement("a");
  a.href = url;
  a.download = "单据导入模板.csv";
  a.click();
  URL.revokeObjectURL(url);
  toast("模板已下载", "success");
});

if ($("exportCsvBtn")) $("exportCsvBtn").addEventListener("click", exportCSV);
if ($("exportReportBtn")) $("exportReportBtn").addEventListener("click", exportAuditReport);

$("clearImportHistory").addEventListener("click", function () {
  state.importHistory = [];
  safeLocalSet(KEY, JSON.stringify(state));
  renderImportHistory();
  toast("导入记录已清空", "info");
});

$("clearLocalData").addEventListener("click", function () {
  if (!confirm("确认清除演示缓存？页面将恢复为初始样例数据，并回到登录页。账号初始化信息也会被清除。")) return;
  localStorage.removeItem(KEY);
  localStorage.removeItem(SESSION_KEY);
  localStorage.removeItem(CREDENTIALS_KEY);
  state = structuredClone(seed);
  auditCache.clear();
  $("loginScreen").classList.remove("hidden");
  render();
  toast("演示缓存已清除", "success");
});

$("logoutButton").addEventListener("click", function () {
  localStorage.removeItem(SESSION_KEY);
  closeDetailDrawer();
  $("loginScreen").classList.remove("hidden");
  save("退出系统", "系统", "返回登录页");
});

// [FIX-8] 恢复样例加确认
$("resetData").addEventListener("click", function () {
  if (!confirm("确认恢复为样例数据？当前所有修改（新增单据、调整规则、审核操作）将被清除。")) return;
  state = structuredClone(seed);
  auditCache.clear();
  safeLocalSet(KEY, JSON.stringify(state));
  $("loginScreen").classList.add("hidden");
  render();
  toast("已恢复样例数据", "success");
});

$("voucherForm").addEventListener("submit", function (event) {
  event.preventDefault();
  var data = Object.fromEntries(new FormData(event.currentTarget).entries());
  state.vouchers.unshift({
    id: genUUID(),
    code: data.code,
    applicant: data.applicant,
    department: data.department,
    type: data.type,
    amount: Number(data.amount),
    budget: Number(data.budget),
    invoice: data.invoice,
    invoiceStatus: data.invoiceStatus,
    approvalStatus: data.approvalStatus,
    payee: data.payee,
    contractNo: data.contractNo,
    subject: data.subject,
    attachment: data.attachment,
    attachmentItems: data.attachmentItems,
    summary: data.summary,
    decision: "待审核"
  });
  event.currentTarget.reset();
  save("提交智能审核", data.code, "已进入自动审核台账");
  toast("单据 " + escapeHtml(data.code) + " 已提交审核", "success");
  goView("review");
});

$("ruleForm").addEventListener("submit", function (event) {
  event.preventDefault();
  var data = Object.fromEntries(new FormData(event.currentTarget).entries());
  var exists = state.rules.some(function (r) { return r.id === data.id; });
  if (exists) {
    state.rules = state.rules.map(function (r) { return r.id === data.id ? data : r; });
    save("更新审核规则", data.id, data.name);
    toast("规则 " + escapeHtml(data.id) + " 已更新", "success");
  } else {
    state.rules.push(data);
    save("新增审核规则", data.id, data.name);
    toast("规则 " + escapeHtml(data.id) + " 已新增", "success");
  }
});

$("testRule").addEventListener("click", function () {
  var form = $("ruleForm");
  var data = Object.fromEntries(new FormData(form).entries());
  var sample = state.vouchers.find(function (v) { return v.code === data.testCode; }) || state.vouchers[0];
  if (!sample) return;
  if (String(data.enabled) === "false") {
    $("ruleTestResult").innerHTML = "规则已停用，当前不会参与审核。";
    return;
  }
  var originalRules = state.rules.map(function (rule) { return Object.assign({}, rule); });
  var exists = false;
  state.rules = state.rules.map(function (rule) {
    if (rule.id === data.id) {
      exists = true;
      return Object.assign({}, data);
    }
    return rule;
  });
  if (!exists) state.rules.push(Object.assign({}, data));
  auditCache.delete(sample.id);
  var result = auditVoucher(sample);
  state.rules = originalRules;
  auditCache.delete(sample.id);
  var matched = result.findings.filter(function (finding) { return finding.id === data.id; });
  $("ruleTestResult").innerHTML = matched.length
    ? "测试结果：规则 <b>" + escapeHtml(data.id) + "</b> 会命中单据 <b>" + escapeHtml(sample.code) + "</b>，风险等级为 <b>" + escapeHtml(data.level) + "</b>。"
    : "测试结果：规则 <b>" + escapeHtml(data.id) + "</b> 暂未命中单据 <b>" + escapeHtml(sample.code) + "</b>。";
});

// ==================== 委托事件 ====================
document.body.addEventListener("click", function (event) {
  if (event.target.dataset.go) { goView(event.target.dataset.go); }
  if (event.target.dataset.focus) { currentFocusId = event.target.dataset.focus; goView("decision"); }
  if (event.target.dataset.detail) { openDetailDrawer(event.target.dataset.detail); }
  if (event.target.dataset.accept) {
    var voucher = state.vouchers.find(function (v) { return v.id === event.target.dataset.accept; });
    if (voucher) { var before = voucher.decision; voucher.decision = "已通过"; save("采纳系统审核建议", voucher.code, "已记录人工采纳结果", before); toast("已通过 " + escapeHtml(voucher.code), "success"); }
  }
  if (event.target.dataset.return) {
    var voucher = state.vouchers.find(function (v) { return v.id === event.target.dataset.return; });
    if (voucher) { var beforeState = voucher.decision; voucher.decision = "已退回补充"; save("退回单据补充资料", voucher.code, "已记录退回意见", beforeState); toast("已退回 " + escapeHtml(voucher.code), "info"); }
  }
  if (event.target.dataset.review) {
    var voucherReview = state.vouchers.find(function (v) { return v.id === event.target.dataset.review; });
    if (voucherReview) { var beforeReview = voucherReview.decision; voucherReview.decision = "已提交复核"; save("提交人工复核", voucherReview.code, "已提交复核队列", beforeReview); toast("已提交复核 " + escapeHtml(voucherReview.code), "info"); }
  }
  if (event.target.dataset.deleteRule) {
    var id = event.target.dataset.deleteRule;
    if (!confirm("确认删除规则 " + escapeHtml(id) + "？")) return;
    state.rules = state.rules.filter(function (r) { return r.id !== id; });
    save("删除审核规则", id, "规则已移除");
    toast("规则 " + escapeHtml(id) + " 已删除", "success");
  }
  if (event.target.dataset.toggleRule) {
    var rid = event.target.dataset.toggleRule;
    var targetRule = state.rules.find(function (r) { return r.id === rid; });
    if (targetRule) {
      var prev = String(targetRule.enabled) === "false" ? "停用" : "启用";
      targetRule.enabled = String(targetRule.enabled) === "false" ? "true" : "false";
      save("切换规则状态", rid, String(targetRule.enabled) === "false" ? "停用" : "启用", prev);
      toast("规则 " + escapeHtml(rid) + " 已" + (String(targetRule.enabled) === "false" ? "停用" : "启用"), "success");
    }
  }
  // 分页按钮
  if (event.target.dataset.revPage === "prev") { if (reviewPage > 1) { reviewPage--; renderReview(); } }
  if (event.target.dataset.revPage === "next") { reviewPage++; renderReview(); }
});

// ==================== 初始化 ====================
bindDrop();
var resizeTimer = 0;
window.addEventListener("resize", function () {
  clearTimeout(resizeTimer);
  resizeTimer = setTimeout(function () {
    if (currentView === "dashboard") drawCharts();
    if (currentView === "risk") drawRiskTrendChart();
  }, 120);
});
if (localStorage.getItem(SESSION_KEY) === "active") $("loginScreen").classList.add("hidden");
render();

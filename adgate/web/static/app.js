const state = {
  token: localStorage.getItem("adgate.token") || "",
  timer: 0,
};
let generation = 0;
let shellReady = false;

const PAGES = [
  ["overview", "总览"],
  ["access", "接入"],
  ["ad", "Active Directory"],
  ["vpn", "VPN"],
  ["proxy", "监听"],
  ["egress", "出口网卡"],
  ["access-control", "访问控制"],
  ["frp", "内网穿透"],
  ["users", "本地账户"],
  ["logs", "会话日志"],
];

function esc(value) {
  return String(value ?? "").replace(/[&<>"']/g, (ch) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  }[ch]));
}

function clearSession() {
  state.token = "";
  localStorage.removeItem("adgate.token");
  clearInterval(state.timer);
  shellReady = false;
  generation += 1;
}

async function api(path, options = {}) {
  const response = await fetch(path, {
    method: options.method || "GET",
    headers: {
      "Content-Type": "application/json",
      ...(state.token ? { Authorization: `Bearer ${state.token}` } : {}),
    },
    body: options.body === undefined ? undefined : JSON.stringify(options.body),
  });
  const data = await response.json().catch(() => ({}));
  if (response.status === 401 && path !== "/api/login") {
    clearSession();
    showLogin(typeof data.detail === "string" ? data.detail : "请先登录");
    throw new Error("请先登录");
  }
  if (!response.ok) {
    const detail = data.detail || data.message || "请求失败";
    throw new Error(typeof detail === "string" ? detail : "请求失败");
  }
  return data;
}

document.addEventListener("click", async (event) => {
  const anchor = event.target.closest("a[data-admin-download]");
  if (!anchor) return;
  event.preventDefault();
  try {
    const path = anchor.getAttribute("href");
    if (!["/download/adgate-client.py", "/download/adgate.ovpn"].includes(path)) return;
    const response = await fetch(path, { headers: { Authorization: `Bearer ${state.token}` }, redirect: "error" });
    if (!response.ok) throw new Error("下载失败，请检查登录状态和服务配置");
    const link = document.createElement("a");
    link.href = URL.createObjectURL(await response.blob());
    link.download = path.split("/").pop();
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 1000);
  } catch (error) {
    toast(error.message, true);
  }
});

function toast(text, bad = false) {
  const node = document.getElementById("toast");
  if (!node) return;
  node.textContent = text;
  node.className = bad ? "bad" : "";
}

function field(label, key, value, options = {}) {
  const hint = options.hint ? `<p class="hint">${esc(options.hint)}</p>` : "";
  const section = options.section ? ` data-section="${options.section}"` : "";
  if (options.kind === "check") {
    return `<label class="check"><input${section} data-field="${key}" type="checkbox" ${value ? "checked" : ""}><span>${esc(label)}</span></label>`;
  }
  if (options.options) {
    const items = options.options.map(([itemValue, text]) =>
      `<option value="${esc(itemValue)}" ${value === itemValue ? "selected" : ""}>${esc(text)}</option>`).join("");
    return `<label class="field"><span>${esc(label)}</span><select${section} data-field="${key}">${items}</select>${hint}</label>`;
  }
  const type = options.type || "text";
  const placeholder = options.placeholder ? ` placeholder="${esc(options.placeholder)}"` : "";
  return `<label class="field"><span>${esc(label)}</span><input${section} data-field="${key}" type="${esc(type)}" value="${esc(value ?? "")}"${placeholder}>${hint}</label>`;
}

function textareaField(label, key, value, hint = "", options = {}) {
  const section = options.section ? ` data-section="${esc(options.section)}"` : "";
  return `<label class="field field-wide"><span>${esc(label)}</span><textarea${section} data-field="${esc(key)}" rows="9">${esc(value ?? "")}</textarea>${hint ? `<p class="hint">${esc(hint)}</p>` : ""}</label>`;
}

function readFields(root, section) {
  const data = {};
  const selector = section ? `[data-section="${section}"][data-field]` : "[data-field]";
  root.querySelectorAll(selector).forEach((el) => {
    if (el.type === "checkbox") data[el.dataset.field] = el.checked;
    else if (el.type === "number") data[el.dataset.field] = Number(el.value);
    else data[el.dataset.field] = el.value.trim();
  });
  return data;
}

async function saveSection(name, body, button) {
  button.disabled = true;
  try {
    const result = await api(`/api/settings/${name}`, { method: "PUT", body });
    toast("已保存");
    return result;
  } catch (error) {
    toast(error.message, true);
    return null;
  } finally {
    button.disabled = false;
  }
}

function endpointCards(endpoints) {
  const items = [...(endpoints.direct || []), ...(endpoints.public || [])];
  if (!items.length) return `<p class="muted">还没有开放的代理端口。</p>`;
  return `<div class="endpoint-grid">${items.map((item) => `
    <article class="panel endpoint-card">
      <div class="panel-head">
        <h2>${esc(item.title)}</h2>
        <span class="pill ${item.ready ? "ok" : "wait"}">${item.ready ? "可用" : "未就绪"}</span>
      </div>
      <p class="mono">${esc(item.proxy)}</p>
      <p class="hint">${esc(item.scope)}。${esc(endpoints.auth_hint || "")}</p>
      <p class="command">${esc(item.command)}</p>
      <div class="actions">
        <button type="button" data-copy="${esc(item.link)}">复制链接</button>
        <button type="button" data-copy="${esc(item.command)}">复制命令</button>
      </div>
    </article>`).join("")}</div>`;
}

function showLogin(message = "") {
  clearInterval(state.timer);
  shellReady = false;
  document.getElementById("app").innerHTML = `
    <div class="login-wrap">
      <form class="card login-card" id="login-form">
        <p class="eyebrow">AdGate 网络代理网关</p>
        <h1>控制台</h1>
        <p class="lead">管理代理端口、AD 认证和 frpc 穿透。客户端连接用的是 AD 账户，不是这个后台密码。</p>
        ${message ? `<p class="banner bad">${esc(message)}</p>` : ""}
        <div class="form">
          <label class="field"><span>管理员</span><input name="username" autocomplete="username" value="admin"></label>
          <label class="field"><span>密码</span><input name="password" type="password" autocomplete="current-password"></label>
        </div>
        <div class="actions form-actions">
          <button class="primary" type="submit">登录</button>
        </div>
      </form>
    </div>`;
  document.getElementById("login-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const form = event.currentTarget;
    const button = form.querySelector("button");
    button.disabled = true;
    try {
      const response = await fetch("/api/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          username: form.username.value.trim(),
          password: form.password.value,
        }),
      });
      const data = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(data.detail || "登录失败");
      state.token = data.token;
      localStorage.setItem("adgate.token", data.token);
      if (!location.hash) location.hash = "#/overview";
      await boot();
    } catch (error) {
      showLogin(error.message);
    }
  });
}

function ensureShell() {
  if (shellReady) return;
  const links = PAGES.map(([id, label]) => `<a href="#/${id}" data-page="${id}">${label}</a>`).join("");
  document.getElementById("app").innerHTML = `
    <div class="shell">
      <aside>
        <div class="brand"><div class="mark">AG</div><div><strong>AdGate</strong><small>网络代理网关</small></div></div>
        <nav>${links}</nav>
        <div class="aside-foot">后台只管理服务。用户用 AD 账户连接代理。</div>
      </aside>
      <section class="workspace">
        <header class="topbar"><div id="crumb"></div><button id="logout" type="button">退出</button></header>
        <div id="toast"></div>
        <div id="content"></div>
      </section>
    </div>`;
  document.getElementById("logout").addEventListener("click", async () => {
    await fetch("/api/logout", { method: "POST", headers: { Authorization: `Bearer ${state.token}` } });
    clearSession();
    showLogin("已退出");
  });
  document.getElementById("content").addEventListener("click", async (event) => {
    const button = event.target.closest("[data-copy]");
    if (!button) return;
    try {
      await navigator.clipboard.writeText(button.dataset.copy);
      const old = button.textContent;
      button.textContent = "已复制";
      setTimeout(() => { button.textContent = old; }, 1000);
    } catch {
      toast("复制失败，请手动选择文本", true);
    }
  });
  shellReady = true;
}

async function renderOverview(content, mine) {
  const draw = async () => {
    const [data, egress] = await Promise.all([
      api("/api/overview"),
      api("/api/egress").catch(() => null),
    ]);
    if (mine !== generation) return;
    const socks = data.proxy.socks;
    const socks5h = data.proxy.socks5h;
    const http = data.proxy.http;
    const warning = data.auth_mode === "ldap" && !data.ad_ready
      ? `<p class="banner">AD 还没配完整。用户现在无法通过域账户连接。</p>` : "";
    content.innerHTML = `
      ${warning}
      <article class="panel health-panel">
        <div class="panel-head"><h2>服务链路</h2><span class="hint">自动刷新</span></div>
        ${healthChain([
          ["接入", data.vpn.running || socks.running || socks5h.running || http.running, data.vpn.running ? "VPN 运行中" : "代理监听中"],
          ["认证", data.auth_mode === "local" || data.ad_ready, data.auth_mode === "local" ? "本地账户" : "AD / LDAP"],
          ["转发", socks.running || socks5h.running || http.running, [socks.running && "SOCKS5", socks5h.running && "SOCKS5H", http.running && "HTTP"].filter(Boolean).join(" + ") || "未监听"],
          ["出口", egress?.active, egress?.active || (egress?.error || "未获取出口状态")],
        ])}
      </article>
      <div class="grid">
        <article class="stat"><span>认证</span><b>${data.auth_mode === "ldap" ? "AD / LDAP" : "本地账户"}</b></article>
        <article class="stat"><span>SOCKS5</span><b>${socks.running ? esc(socks.bound) : "未监听"}</b><p class="hint">${esc(socks.error || (socks.running ? "正在接受连接" : socks.configured))}</p></article>
        <article class="stat"><span>SOCKS5H</span><b>${socks5h.running ? esc(socks5h.bound) : "未启用"}</b><p class="hint">${esc(socks5h.error || (socks5h.running ? "域名由 AdGate 解析" : socks5h.configured))}</p></article>
        <article class="stat"><span>HTTP 代理</span><b>${http.running ? esc(http.bound) : "未监听"}</b><p class="hint">${esc(http.error || (http.running ? "正在接受连接" : http.configured))}</p></article>
        <article class="stat"><span>frpc</span><b>${data.frp.running ? "已连接" : "未运行"}</b><p class="hint">${esc(data.frp.last_error || (data.frp.enabled ? "正在使用配置的 frps" : "穿透未启用"))}</p></article>
      </div>
      ${endpointCards(data.endpoints)}
      <article class="panel" style="margin-top:14px">
        <div class="panel-head"><h2>当前会话</h2><span class="pill">${data.active.length}</span></div>
        ${sessionTable(data.active)}
      </article>`;
  };
  await draw();
  clearInterval(state.timer);
  state.timer = setInterval(() => {
    if (mine !== generation) return;
    draw().catch(() => {});
  }, 5000);
}

function healthChain(nodes) {
  return `<div class="health-chain">${nodes.map(([label, ok, detail]) => {
    const ready = Boolean(ok);
    return `<div class="health-node ${ready ? "ready" : "warning"}"><strong>${esc(label)}</strong><span>${ready ? "正常" : "检查"}</span><small>${esc(detail)}</small></div>`;
  }).join('<span class="health-arrow">→</span>')}</div>`;
}

function sessionTable(rows) {
  if (!rows.length) return `<p class="muted">现在没有转发中的连接。</p>`;
  const body = rows.map((row) => `<tr>
    <td>${esc(row.username)}</td><td>${esc(row.proto)}</td><td>${esc(row.client)}</td>
    <td class="mono">${esc(row.target)}</td><td>${formatDuration(row.duration_seconds)}</td><td>${formatBytes(row.bytes_up)} / ${formatBytes(row.bytes_down)}</td>
  </tr>`).join("");
  return `<div class="table-wrap"><table><thead><tr><th>账户</th><th>协议</th><th>来源</th><th>目标</th><th>在线时长</th><th>上传 / 下载</th></tr></thead><tbody>${body}</tbody></table></div>`;
}

function formatBytes(value) {
  let size = Number(value || 0);
  const units = ["B", "KB", "MB", "GB", "TB"];
  let unit = 0;
  while (size >= 1024 && unit < units.length - 1) { size /= 1024; unit += 1; }
  return `${size >= 10 || unit === 0 ? size.toFixed(0) : size.toFixed(1)} ${units[unit]}`;
}

function formatDuration(value) {
  let seconds = Math.max(0, Number(value || 0));
  if (seconds < 60) return `${seconds} 秒`;
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes} 分 ${Math.floor(seconds % 60)} 秒`;
  const hours = Math.floor(minutes / 60);
  return `${hours} 小时 ${minutes % 60} 分`;
}

function vpnRouteStrategy(mode) {
  const values = {
    company: {
      label: "仅公司内网走 VPN",
      detail: "客户端只接收公司内网路由，其余流量继续使用当前网络。",
      defaultPath: "本地直连",
      vpnTargets: "公司内网网段",
      localTargets: "其他地址",
    },
    overseas: {
      label: "海外走 VPN，国内直连",
      detail: "客户端默认进入 VPN，再把国内网段和自定义网段交回本地网关。",
      defaultPath: "VPN",
      vpnTargets: "海外地址和公司内网",
      localTargets: "国内网段和自定义直连网段",
    },
    full: {
      label: "全部流量走 VPN",
      detail: "客户端使用 VPN 作为默认出口，适合统一从服务器访问外部网络。",
      defaultPath: "VPN",
      vpnTargets: "所有 IPv4 地址",
      localTargets: "无",
    },
  };
  return values[mode] || values.company;
}

function renderVpnRoutePolicy(mode, sourceEnabled) {
  const strategy = vpnRouteStrategy(mode);
  return `
    <div class="route-summary-head"><strong>当前生效策略</strong><span class="pill ok">${esc(strategy.label)}</span></div>
    <p class="hint">${esc(strategy.detail)}</p>
    <div class="route-flow" aria-label="VPN 路由流向">
      <div><strong>用户设备</strong><small>连接 VPN 后</small></div>
      <span>按目标 IP 判断</span>
      <div><strong>${esc(strategy.vpnTargets)}</strong><small>进入 VPN</small></div>
      <span>其余地址</span>
      <div><strong>${esc(strategy.localTargets)}</strong><small>${esc(strategy.defaultPath)}</small></div>
    </div>
    <p class="hint">${sourceEnabled ? "来源条件路由已启用，会优先改写指定目标的客户端路由。" : "来源条件路由已暂停，不会按来源地址改写路由。"}</p>`;
}

async function renderAccess(content) {
  const [settings, overview] = await Promise.all([api("/api/settings"), api("/api/overview")]);
  const portal = settings.portal;
  content.innerHTML = `
    <article class="panel">
      <h2>发给用户的地址</h2>
      <p class="hint">直连地址来自“对外地址”，留空时用浏览器访问后台时的主机名。穿透地址来自 frps 的公网主机和远程端口。</p>
      <p><a href="${esc(overview.endpoints.portal)}" target="_blank" rel="noreferrer">打开接入门户</a>
         · <a href="/download/adgate-client.py" data-admin-download>下载客户端</a></p>
    </article>
    ${endpointCards(overview.endpoints)}
    <article class="panel">
      <h2>门户文案</h2>
      <div class="form" id="portal-form">
        ${field("开放门户", "enabled", portal.enabled, { kind: "check" })}
        ${field("标题", "title", portal.title)}
        ${field("说明", "notice", portal.notice)}
      </div>
      <div class="actions form-actions"><button class="primary" id="save-portal" type="button">保存门户</button></div>
    </article>`;
  content.querySelector("#save-portal").onclick = (event) => {
    saveSection("portal", readFields(content.querySelector("#portal-form")), event.currentTarget);
  };
}

async function renderAd(content) {
  const settings = await api("/api/settings");
  const ad = settings.ad;
  content.innerHTML = `
    <article class="panel">
      <h2>域控</h2>
      <p class="hint">推荐填写服务账户。服务端先搜索用户，再拿用户输入的密码做一次绑定，避免连续试密码把账户锁住。用户登录密码仅用于认证。服务账户密码会保存在本地数据库，请限制数据卷访问。</p>
      <div class="form" id="ad-form">
        ${field("域控地址", "server", ad.server, { placeholder: "ldaps://dc01.corp.example.com:636" })}
        ${field("AD 域名", "domain", ad.domain, { placeholder: "corp.example.com", hint: "用户只输入 sAMAccountName 时，拼成 用户名@域名" })}
        ${field("NetBIOS", "netbios", ad.netbios, { placeholder: "CORP" })}
        ${field("Base DN", "base_dn", ad.base_dn, { placeholder: "DC=corp,DC=example,DC=com" })}
        ${field("服务账户 DN", "bind_dn", ad.bind_dn)}
        ${field("服务账户密码", "bind_password", "", { type: "password", placeholder: ad.bind_password_set ? "已保存，留空则不修改" : "" })}
        ${field("用户过滤器", "user_filter", ad.user_filter, { hint: "必须包含 {username}" })}
        ${field("连接超时（秒）", "connect_timeout", ad.connect_timeout, { type: "number" })}
        ${field("StartTLS", "start_tls", ad.start_tls, { kind: "check" })}
        ${field("校验 TLS 证书", "verify_cert", ad.verify_cert, { kind: "check" })}
      </div>
      <div class="actions form-actions">
        <button class="primary" id="save-ad" type="button">保存</button>
        <button id="probe-ad" type="button">测试服务账户</button>
      </div>
      <p id="ad-result" class="hint"></p>
    </article>
    <article class="panel">
      <h2>试一次用户登录</h2>
      <p class="hint">使用上面已经保存的 AD 配置。这里的密码不会被保存。</p>
      <div class="form" id="ad-test">
        ${field("用户名", "username", "")}
        ${field("密码", "password", "", { type: "password" })}
      </div>
      <div class="actions form-actions"><button id="test-ad" type="button">测试登录</button></div>
    </article>`;
  content.querySelector("#save-ad").onclick = async (event) => {
    const saved = await saveSection("ad", readFields(content.querySelector("#ad-form")), event.currentTarget);
    if (saved) content.querySelector("#ad-result").textContent = "AD 配置已保存。";
  };
  content.querySelector("#probe-ad").onclick = async () => {
    const result = await api("/api/ad/probe", { method: "POST", body: {} }).catch((error) => ({ ok: false, message: error.message }));
    content.querySelector("#ad-result").textContent = result.message;
  };
  content.querySelector("#test-ad").onclick = async () => {
    const body = readFields(content.querySelector("#ad-test"));
    const result = await api("/api/ad/test", { method: "POST", body }).catch((error) => ({ ok: false, message: error.message }));
    content.querySelector("#ad-result").textContent = result.message;
  };
}

async function renderProxy(content) {
  const settings = await api("/api/settings");
  const proxy = settings.proxy;
  const web = settings.web;
  content.innerHTML = `
    <article class="panel">
      <h2>代理监听</h2>
      <p class="hint">客户端必须提供账户密码。AD 模式核对域账户，本地模式只用于没有域控时的联调。</p>
      <div class="form" id="proxy-form">
        ${field("认证方式", "auth_mode", proxy.auth_mode, { section: "proxy", options: [["ldap", "AD / LDAP"], ["local", "本地账户"]] })}
        ${field("对外地址", "advertise_host", proxy.advertise_host, { section: "proxy", placeholder: "留空则使用访问后台时的主机名", hint: "写用户能访问到的 IP 或域名" })}
        ${field("启用 SOCKS5", "socks_enabled", proxy.socks_enabled, { section: "proxy", kind: "check" })}
        ${field("SOCKS 地址", "socks_host", proxy.socks_host, { section: "proxy" })}
        ${field("SOCKS 端口", "socks_port", proxy.socks_port, { section: "proxy", type: "number" })}
        ${field("启用 SOCKS5H 专用入口", "socks5h_enabled", proxy.socks5h_enabled, { section: "proxy", kind: "check" })}
        ${field("SOCKS5H 地址", "socks5h_host", proxy.socks5h_host || "0.0.0.0", { section: "proxy", hint: "独立入口，目标服务请使用 socks5h://" })}
        ${field("SOCKS5H 端口", "socks5h_port", proxy.socks5h_port || 1081, { section: "proxy", type: "number" })}
        ${textareaField("SOCKS5H DNS 手动覆盖", "socks5h_dns_upstreams", proxy.socks5h_dns_upstreams ?? "", "每行一个 IPv4。留空时需要启用出口服务并同步网卡 DNS，未取得上游时域名解析会失败。", { section: "proxy" })}
        ${field("启用 HTTP", "http_enabled", proxy.http_enabled, { section: "proxy", kind: "check" })}
        ${field("HTTP 地址", "http_host", proxy.http_host, { section: "proxy" })}
        ${field("HTTP 端口", "http_port", proxy.http_port, { section: "proxy", type: "number" })}
      </div>
      <div class="actions form-actions"><button class="primary" id="save-proxy" type="button">保存并重载代理</button></div>
    </article>
    <article class="panel">
      <h2>后台监听</h2>
      <p class="hint">修改后要重启 adgate 进程才会换后台端口。当前页面仍然留在这次启动的端口上。</p>
      <div class="form" id="web-form">
        ${field("地址", "host", web.host, { section: "web" })}
        ${field("端口", "port", web.port, { section: "web", type: "number" })}
      </div>
      <div class="actions form-actions"><button id="save-web" type="button">保存后台地址</button></div>
    </article>`;
  content.querySelector("#save-proxy").onclick = (event) => {
    saveSection("proxy", readFields(content.querySelector("#proxy-form"), "proxy"), event.currentTarget);
  };
  content.querySelector("#save-web").onclick = (event) => {
    saveSection("web", readFields(content.querySelector("#web-form"), "web"), event.currentTarget);
  };
}

async function renderFrp(content, mine) {
  const settings = await api("/api/settings");
  const overview = await api("/api/overview");
  if (mine !== generation) return;
  const frp = settings.frp;
  content.innerHTML = `
    <article class="panel">
      <h2>连接公网 frps</h2>
      <p class="hint">AdGate 在本机运行 frpc，主动连到你自己的 frps。令牌需要和 frps 的 auth.token 一致。后台端口默认不穿透。</p>
      <div class="form" id="frp-form">
        ${field("启用", "enabled", frp.enabled, { kind: "check" })}
        ${field("frpc 程序", "binary", frp.binary, { hint: "在 PATH 中的名字，或绝对路径" })}
        ${field("frps 地址", "server_addr", frp.server_addr)}
        ${field("frps 端口", "server_port", frp.server_port, { type: "number" })}
        ${field("令牌", "token", "", { type: "password", placeholder: frp.token_set ? "已保存，留空则不修改" : "与 frps 相同" })}
        ${field("公网访问地址", "public_host", frp.public_host, { hint: "用户实际连接的主机名。留空则使用 frps 地址" })}
        ${field("TLS", "tls", frp.tls, { kind: "check", })}
        ${field("穿透 SOCKS", "expose_socks", frp.expose_socks, { kind: "check" })}
        ${field("SOCKS 远程端口", "remote_socks_port", frp.remote_socks_port, { type: "number" })}
        ${field("穿透 SOCKS5H", "expose_socks5h", frp.expose_socks5h, { kind: "check" })}
        ${field("SOCKS5H 远程端口", "remote_socks5h_port", frp.remote_socks5h_port || 16081, { type: "number" })}
        ${field("穿透 HTTP", "expose_http", frp.expose_http, { kind: "check" })}
        ${field("HTTP 远程端口", "remote_http_port", frp.remote_http_port, { type: "number" })}
        ${field("穿透后台", "expose_admin", frp.expose_admin, { kind: "check" })}
        ${field("后台远程端口", "remote_admin_port", frp.remote_admin_port, { type: "number" })}
        ${field("穿透 VPN", "expose_vpn", frp.expose_vpn, { kind: "check" })}
        ${field("VPN 远程端口", "remote_vpn_port", frp.remote_vpn_port, { type: "number" })}
      </div>
      <div class="actions form-actions">
        <button class="primary" id="save-frp" type="button">保存并应用</button>
        <button id="stop-frp" type="button">停止穿透</button>
      </div>
      <p class="hint" id="frp-error">${esc(overview.frp.last_error || "")}</p>
      <h2 class="section-title">frpc 输出</h2>
      <pre id="frp-log">${esc((overview.frp.log_tail || []).join("\n"))}</pre>
      <h2 class="section-title">将要写入的配置</h2>
      <pre>${esc(overview.frp.config_preview || "")}</pre>
    </article>`;
  content.querySelector("#save-frp").onclick = async (event) => {
    const result = await saveSection("frp", readFields(content.querySelector("#frp-form")), event.currentTarget);
    if (!result || mine !== generation) return;
    content.querySelector("#frp-error").textContent = result.frp.last_error || (result.frp.running ? "frpc 已启动" : "已保存");
    content.querySelector("#frp-log").textContent = (result.frp.log_tail || []).join("\n");
  };
  content.querySelector("#stop-frp").onclick = async (event) => {
    const body = readFields(content.querySelector("#frp-form"));
    body.enabled = false;
    const result = await saveSection("frp", body, event.currentTarget);
    if (result) content.querySelector("#frp-error").textContent = "穿透已停止";
  };
}

async function renderAccessControl(content) {
  const settings = await api("/api/settings");
  const access = settings.access;
  content.innerHTML = `
    <article class="panel">
      <div class="panel-head"><h2>用户访问控制</h2><span class="pill ${access.user_enabled ? "ok" : "wait"}">${access.user_enabled ? "已启用" : "默认关闭"}</span></div>
      <p class="hint">应用于 AD、本地账户、SOCKS5、HTTP 和 OpenVPN。用户名不区分大小写，域账号可填写完整名称或短用户名。</p>
      <div class="form" id="user-access-form">
        ${field("启用用户控制", "user_enabled", access.user_enabled, { kind: "check" })}
        ${field("规则模式", "user_mode", access.user_mode, { options: [["blacklist", "黑名单：拒绝列表内用户"], ["whitelist", "白名单：只允许列表内用户"]] })}
        ${textareaField("用户列表", "users", access.users, "每行一个用户；以 # 开头的行是注释")}
      </div>
    </article>
    <article class="panel">
      <div class="panel-head"><h2>目标访问控制</h2><span class="pill ${access.target_enabled ? "ok" : "wait"}">${access.target_enabled ? "已启用" : "默认关闭"}</span></div>
      <p class="hint">SOCKS5/HTTP 支持域名、IP、CIDR 和端口；OpenVPN 只能执行 IPv4/CIDR 规则。保存后代理立即生效，VPN 需要重启系统服务。</p>
      <div class="form" id="target-access-form">
        ${field("启用目标控制", "target_enabled", access.target_enabled, { kind: "check" })}
        ${field("规则模式", "target_mode", access.target_mode, { options: [["blacklist", "黑名单：拒绝匹配目标"], ["whitelist", "白名单：只允许匹配目标"]] })}
        ${textareaField("目标列表", "targets", access.targets, "每行一条，例如 10.0.0.0/8、192.0.2.10、.example.com、example.com:443")}
      </div>
      <p class="banner">启用 VPN 目标白名单时，至少填写一个 IPv4 或 CIDR；仅填写域名会导致 VPN 流量全部被拒绝。</p>
      <div class="actions form-actions"><button class="primary" id="save-access" type="button">保存访问控制</button></div>
    </article>`;
  content.querySelector("#save-access").onclick = async (event) => {
    const body = {
      ...readFields(content.querySelector("#user-access-form")),
      ...readFields(content.querySelector("#target-access-form")),
    };
    const result = await saveSection("access", body, event.currentTarget);
    if (result) renderAccessControl(content);
  };
}

async function renderVpn(content) {
  const [settings, overview, domestic] = await Promise.all([api("/api/settings"), api("/api/overview"), api("/api/vpn/domestic-routes")]);
  const vpn = settings.vpn;
  const status = overview.vpn;
  const clients = status.clients || [];
  const rows = clients.map((client) => `<tr>
    <td>${esc(client.username)}</td><td>${esc(client.remote)}</td><td>${esc(client.vpn_ip)}</td>
    <td>${client.bytes_in} / ${client.bytes_out}</td><td>${esc(client.connected)}</td>
  </tr>`).join("");
  const service = status.running
    ? `<span class="pill ok">运行中 · PID ${status.pid}</span>`
    : `<span class="pill wait">${status.managed || status.installed ? "服务未运行" : "等待安装系统服务"}</span>`;
  content.innerHTML = `
    <article class="panel">
      <div class="panel-head"><h2>路由生效检查</h2><button id="refresh-vpn" type="button">刷新状态</button></div>
      <p id="vpn-applied"></p>
      <p id="vpn-push" class="hint"></p>
      <form class="actions" id="route-test">
        <label class="field"><span>来源 IPv4（启用条件路由时必填）</span><input placeholder="10.80.9.91" id="route-source"></label>
        <label class="field"><span>目标 IPv4</span><input required placeholder="10.80.8.44" id="route-ip"></label>
        <button type="submit">测试路由</button>
      </form>
      <p id="route-result" aria-live="polite" class="hint">这里只检查服务端将下发的规则。客户端本地已有的更精确路由仍可能影响最终路径。</p>
    </article>
    <article class="panel">
      <div class="panel-head"><h2>OpenVPN 服务</h2>${service}</div>
      <p class="hint">Windows、Linux、Android 和 iOS 导入同一个 .ovpn 文件，连接时输入 AD 账户和密码。</p>
      <div class="form" id="vpn-form">
        ${field("启用 VPN", "enabled", vpn.enabled, { kind: "check" })}
        ${field("OpenVPN 程序", "binary", vpn.binary)}
        ${field("对外地址", "host", vpn.host, { placeholder: "公网 IP 或域名", hint: "留空时使用访问门户的主机名" })}
        ${field("端口", "port", vpn.port, { type: "number" })}
        ${field("协议", "protocol", vpn.protocol, { options: [["tcp", "TCP"], ["udp", "UDP"]] })}
        ${field("VPN 地址池", "network", vpn.network)}
        ${field("客户端 DNS", "dns", vpn.dns, { placeholder: "192.0.2.53" })}
        ${field("智能 DNS", "smart_dns", vpn.smart_dns !== false, { kind: "check" })}
        ${textareaField("公司内部域名", "dns_internal_domains", vpn.dns_internal_domains || "", "留空时使用 AD 域名；每行一个，例如 corp.example.com")}
        ${textareaField("公共 DNS", "dns_public_upstreams", vpn.dns_public_upstreams || "223.5.5.5\n1.1.1.1", "按顺序主备切换，每行一个 IPv4 地址")}
        ${field("路由策略", "routing_mode", vpn.routing_mode || (vpn.full_tunnel ? "full" : "company"), { options: [["company", "仅公司内网走 VPN"], ["overseas", "海外走 VPN，国内直连"], ["full", "全部流量走 VPN"]] })}
        <div id="route-policy-summary" class="route-policy field-wide"></div>
        ${textareaField("公司内网网段", "routes", vpn.routes, "仅“仅公司内网走 VPN”使用。每行一个公司 IPv4 CIDR，例如 10.80.8.0/24")}
        <div class="field-wide">
          <div class="panel-head"><h3>来源条件路由</h3><span class="pill ${vpn.source_routes_enabled ? "ok" : "wait"}">${vpn.source_routes_enabled ? "已启用" : "已暂停"}</span></div>
          ${field("启用来源条件路由", "source_routes_enabled", vpn.source_routes_enabled, {kind:"check"})}
          <p class="hint">来源在列表内时，指定目标走本地网关。其他来源访问这些目标走 VPN。规则优先于基础分流，暂停后保留列表并恢复基础策略。</p>
          <p class="hint">按 OpenVPN 实际看到的来源判断，经过 NAT 或中转时可能是出口地址。仅调整客户端路由，访问权限仍由防火墙和访问控制决定。</p>
          <div class="form">
            ${textareaField("本地直连的来源 IPv4 / 网段", "source_local", vpn.source_local || "", "每行一个，例如 10.80.9.0/24")}
            ${textareaField("指定目标内网 IPv4 / 网段", "source_targets", vpn.source_targets || "", "每行一个，例如 10.80.8.0/24 或 10.80.8.44")}
          </div>
        </div>
        ${field("国内路由聚合前缀", "domestic_route_prefix", vpn.domestic_route_prefix || 16, { type: "number", hint: "仅海外分流使用。建议 /16，数值越小路由越少，也会扩大国内直连范围。" })}
        ${textareaField("自定义本地直连 IP/网段", "local_bypass_routes", vpn.local_bypass_routes || "", "仅“海外走 VPN，国内直连”使用。每行一个 IPv4 CIDR，例如 8.8.8.8/32")}
        <div class="field field-wide" id="domestic-route-status"><span>国内 IPv4 网段</span><p class="hint">由 APNIC 自动更新。原始 ${Number(domestic.configured_count || vpn.domestic_routes_count || 0)} 条，聚合后 ${Number(domestic.effective_count || status.domestic_effective_count || 0)} 条。</p></div>
      </div>
      <div id="vpn-route-findings" class="route-findings"></div>
      <div class="actions form-actions">
        <button class="primary" id="save-vpn" type="button">保存并应用</button>
        <button id="check-vpn" type="button">检查规则</button>
        <button id="update-domestic" type="button">立即更新国内网段</button>
        <a class="button" href="/download/adgate.ovpn" data-admin-download>下载 .ovpn</a>
      </div>
      <p class="hint">国内网段：原始 ${Number(domestic.configured_count || domestic.count || 0)} 条，聚合后 ${Number(domestic.effective_count || status.domestic_effective_count || 0)} 条；${domestic.updated_at ? `最近更新 ${new Date(domestic.updated_at * 1000).toLocaleString()}` : "尚未自动更新"}。数据来源 APNIC。</p>
      ${status.last_error ? `<p class="banner bad">${esc(status.last_error)}</p>` : ""}
      ${status.managed ? `<p class="hint">修改服务端路由将自动重启 OpenVPN，在线用户需重连。端口、协议和地址池由 Docker 部署配置决定。</p>` : status.installed ? "" : `<p class="banner">配置已生成。首次启用系统 VPN 服务需要执行：<span class="mono">sudo sh scripts/install_openvpn_service.sh</span></p>`}
      ${status.installed ? `<p class="hint">修改 VPN 参数后执行 <span class="mono">sudo systemctl restart adgate</span> 使系统服务载入新配置。</p>` : ""}
      <p class="hint">服务配置：${esc(status.config_path || "")}</p>
    </article>
    <article class="panel">
      <div class="panel-head"><h2>在线 VPN 用户</h2><span class="pill">${clients.length}</span></div>
      ${rows ? `<div class="table-wrap"><table><thead><tr><th>账户</th><th>来源</th><th>VPN 地址</th><th>收发字节</th><th>连接时间</th></tr></thead><tbody>${rows}</tbody></table></div>` : `<p class="muted">当前没有 VPN 用户在线。</p>`}
      <h2 class="section-title">OpenVPN 日志</h2>
      <pre>${esc((status.log_tail || []).join("\n"))}</pre>
    </article>`;
  function showStatus(s) {
    content.querySelector("#vpn-applied").textContent = !s.managed ? "请在系统服务中确认配置" :
      s.disabled ? "VPN 已停用" : s.applied ? "已加载当前配置" : "尚未确认生效，请检查 OpenVPN 日志";
    content.querySelector("#vpn-push").textContent = s.last_push ?
      `最近一次成功下发 · 本地直连 ${s.last_push.count} 条 · ${s.last_push.time} UTC` :
      "当前配置暂无下发记录，等待客户端连接";
  }
  const routeForm = content.querySelector("#vpn-form");
  const routeMode = routeForm.querySelector('[data-field="routing_mode"]');
  const routePolicy = content.querySelector("#route-policy-summary");
  const sourceToggle = routeForm.querySelector('[data-field="source_routes_enabled"]');
  function updateRouteEditor() {
    const mode = routeMode.value;
    routePolicy.innerHTML = renderVpnRoutePolicy(mode, sourceToggle.checked);
    const routesField = routeForm.querySelector('[data-field="routes"]').closest(".field");
    const bypassField = routeForm.querySelector('[data-field="local_bypass_routes"]').closest(".field");
    const prefixField = routeForm.querySelector('[data-field="domestic_route_prefix"]').closest(".field");
    const domesticStatus = content.querySelector("#domestic-route-status");
    routesField.hidden = mode !== "company";
    bypassField.hidden = mode !== "overseas";
    prefixField.hidden = mode !== "overseas";
    domesticStatus.hidden = mode !== "overseas";
  }
  showStatus(status);
  updateRouteEditor();
  routeMode.addEventListener("change", updateRouteEditor);
  sourceToggle.addEventListener("change", updateRouteEditor);
  content.querySelector("#refresh-vpn").onclick = async () => {
    try { showStatus(await api("/api/vpn/status")); }
    catch (error) { toast(error.message, true); }
  };
  content.querySelector("#route-test").onsubmit = async (event) => {
    event.preventDefault();
    const ip = content.querySelector("#route-ip").value.trim();
    const output = content.querySelector("#route-result");
    try {
      const source = content.querySelector("#route-source").value.trim();
      const match = await api("/api/vpn/match?" + new URLSearchParams({ip, source}));
      output.textContent = `${ip} → ${match.vpn ? "走 VPN" : "本地直连"} · 命中 ${match.rule}（${match.conditional ? "来源条件路由" : "基础路由"}，按已保存服务端规则）`;
    } catch (error) { output.textContent = error.message; }
  };
  content.querySelector("#check-vpn").onclick = async (event) => {
    const button = event.currentTarget;
    const box = content.querySelector("#vpn-route-findings");
    button.disabled = true;
    try {
      const result = await api("/api/vpn/routes/preview", { method: "POST", body: readFields(content.querySelector("#vpn-form")) });
      const counts = result.counts;
      box.innerHTML = `
        <p>${esc(result.strategy?.label || "当前路由策略")} · 生效公司网段 ${(result.active_counts || {}).routes ?? counts.routes} 条 · 生效本地直连 ${(result.active_counts || {}).bypass ?? counts.bypass} 条 · 来源段 ${counts.source_local} 条 · 目标段 ${counts.source_targets} 条</p>
        ${result.strategy?.detail ? `<p class="hint">${esc(result.strategy.detail)}</p>` : ""}
        ${result.findings.length ? `<div class="findings">${result.findings.map((item) => `<p class="finding ${esc(item.level)}">${esc(item.message)}</p>`).join("")}</div>` : `<p class="route-ok">未发现路由冲突。</p>`}`;
    } catch (error) {
      box.innerHTML = `<p class="banner bad">${esc(error.message)}</p>`;
    } finally {
      button.disabled = false;
    }
  };
  content.querySelector("#save-vpn").onclick = async (event) => {
    if (clients.length && !confirm("如服务配置发生变化，在线 VPN 用户将断开并需要重连。确认应用？")) return;
    const result = await saveSection("vpn", readFields(content.querySelector("#vpn-form")), event.currentTarget);
    if (result) { await renderVpn(content); toast(result.vpn.applied ? "已保存并应用" : "已保存"); }
  };
  content.querySelector("#update-domestic").onclick = async (event) => {
    if (!confirm("更新会重新载入已保存的配置，未保存的修改会丢失，路由变化时 VPN 用户需重连。继续？")) return;
    const button = event.currentTarget;
    button.disabled = true;
    button.textContent = "正在更新";
    try {
      await api("/api/vpn/domestic-routes/update", { method: "POST" });
      await renderVpn(content);
    } catch (error) {
      alert(error.message || String(error));
      button.disabled = false;
      button.textContent = "立即更新国内网段";
    }
  };
}

async function renderUsers(content) {
  const [settings, users] = await Promise.all([api("/api/settings"), api("/api/local-users")]);
  const mode = settings.proxy.auth_mode === "local"
    ? "当前代理使用本地账户，下面的用户可以连接。"
    : "当前代理使用 AD。下面的本地账户不会参与连接，除非把监听页的认证方式改成本地账户。";
  content.innerHTML = `
    <article class="panel">
      <h2>本地账户</h2>
      <p class="banner">${esc(mode)}</p>
      <div class="form" id="user-form">
        ${field("用户名", "username", "")}
        ${field("密码", "password", "", { type: "password", hint: "至少 8 位" })}
      </div>
      <div class="actions form-actions"><button class="primary" id="add-user" type="button">保存账户</button></div>
      <div id="user-table">${userTable(users.users)}</div>
    </article>`;
  content.querySelector("#add-user").onclick = async (event) => {
    const button = event.currentTarget;
    button.disabled = true;
    try {
      const data = await api("/api/local-users", { method: "POST", body: readFields(content.querySelector("#user-form")) });
      content.querySelector("#user-table").innerHTML = userTable(data.users);
      toast("已保存本地账户");
    } catch (error) {
      toast(error.message, true);
    } finally {
      button.disabled = false;
    }
  };
  content.querySelector("#user-table").addEventListener("click", async (event) => {
    const button = event.target.closest("[data-user]");
    if (!button) return;
    const data = await api(`/api/local-users/${encodeURIComponent(button.dataset.user)}`, { method: "DELETE" });
    content.querySelector("#user-table").innerHTML = userTable(data.users);
  });
}

function userTable(users) {
  if (!users.length) return `<p class="muted">还没有本地账户。</p>`;
  const rows = users.map((user) => `<tr><td>${esc(user.username)}</td><td><button class="danger" type="button" data-user="${esc(user.username)}">删除</button></td></tr>`).join("");
  return `<div class="table-wrap"><table><thead><tr><th>用户名</th><th></th></tr></thead><tbody>${rows}</tbody></table></div>`;
}

async function renderLogs(content, mine) {
  content.innerHTML = `
    <div class="panel-head"><h2>实时流量</h2><span class="hint" id="sample-time">正在采样…</span></div>
    <div class="grid" id="live-stats"></div>
    <article class="panel">
      <div class="panel-head"><h2>用户流量 · 近 7 天</h2>
        <input id="user-search" placeholder="搜索账户" aria-label="搜索账户"></div>
      <p class="hint">按北京时间统计 VPN、SOCKS5 和 HTTP 代理。点击账户查看每天的上传和下载。</p>
      <div class="table-wrap"><table><thead><tr><th>账户</th><th>今日上传</th><th>今日下载</th><th>7 天上传</th><th>7 天下载</th><th>7 天合计</th></tr></thead><tbody id="ranking"></tbody></table></div>
      <div id="user-days"></div><p class="hint" id="history-note"></p>
    </article>
    <article class="panel"><div class="panel-head"><h2>服务器负载</h2><span class="hint">包含同机其他服务</span></div><div class="grid" id="host-stats"></div></article>
    <article class="panel">
      <div class="panel-head"><h2>会话明细</h2><div class="actions"><button id="export-logs" type="button">导出当前记录</button><input id="log-filter" placeholder="筛选账户、来源或目标" aria-label="筛选会话"></div></div>
      <p class="hint" id="session-summary"></p>
      <div class="table-wrap"><table><thead><tr><th>开始时间</th><th>账户</th><th>接入方式</th><th>结果</th><th>来源地址</th><th>目标 / VPN 地址</th><th>使用时长</th><th>上传 / 下载</th></tr></thead><tbody id="log-rows"></tbody></table></div>
    </article>`;
  const byId = id => content.querySelector("#" + id);
  const stat = (name, value, hint) => `<article class="stat"><span>${name}</span><b>${value}</b><p class="hint">${hint}</p></article>`;
  const bytes = formatBytes;
  const rate = v => v == null ? "采样中" : bytes(v) + "/s";
  const pct = (v, max) => max ? Math.round(100 * v / max) + "%" : "未启用";
  let data, selected = "", busy = false;
  function users() {
    if (!data) return;
    const today = data.dates[6], accounts = new Map();
    function get(name) {
      if (!accounts.has(name)) accounts.set(name, {name, up:0, down:0, days:{}});
      return accounts.get(name);
    }
    for (const row of data.daily) {
      const user = get(row.username);
      user.days[row.day] = row;
      user.up += row.up;
      user.down += row.down;
    }
    data.active.forEach(r => get(r.username));
    const query = byId("user-search").value.trim().toLowerCase();
    const list = [...accounts.values()].filter(u => u.name.toLowerCase().includes(query))
      .sort((a,b) => b.up + b.down - a.up - a.down);
    byId("ranking").innerHTML = list.map(u => `<tr>
      <td><button class="traffic-user" data-name="${esc(u.name)}" aria-expanded="${selected === u.name}">${esc(u.name)}</button></td>
      <td>${bytes(u.days[today]?.up)}</td><td>${bytes(u.days[today]?.down)}</td>
      <td>${bytes(u.up)}</td><td>${bytes(u.down)}</td><td><strong>${bytes(u.up+u.down)}</strong></td></tr>`).join("") ||
      '<tr><td colspan="6">暂无匹配的流量记录</td></tr>';
    const user = list.find(u => u.name === selected);
    byId("user-days").innerHTML = user ? `<h3>${esc(user.name)} · 每日流量</h3>
      <div class="table-wrap"><table><thead><tr><th>日期</th><th>上传</th><th>下载</th><th>合计</th></tr></thead><tbody>
      ${[...data.dates].reverse().map(d => {
        const row = user.days[d] || {up:0,down:0};
        return `<tr><td>${d}</td><td>${bytes(row.up)}</td><td>${bytes(row.down)}</td><td>${bytes(row.up+row.down)}</td></tr>`;
      }).join("")}</tbody></table></div>` : "";
  }
  function logs() {
    if (!data) return;
    const query = byId("log-filter").value.trim().toLowerCase();
    const active = data.active.map(row => ({...row, status_text:"在线", duration_seconds:Math.max(0,data.at-row.started_at),
      proto_text:({openvpn:"VPN",http:"HTTP 代理",socks5:"SOCKS5"})[row.proto]}));
    const items = active.concat(data.logs).filter(r => [r.username,r.client,r.target].some(v => String(v).toLowerCase().includes(query)));
    const failed = items.filter(r => ["auth_failed","rejected","policy_denied","timeout","refused","unreachable"].includes(r.status)).length;
    byId("session-summary").textContent = `在线会话及最近 200 条记录 · 匹配 ${items.length} 条 · 异常 ${failed} 条`;
    byId("log-rows").innerHTML = items.map(row => `<tr>
      <td>${new Date(row.started_at * 1000).toLocaleString()}</td>
      <td>${esc(row.username)}</td><td>${esc(row.proto_text || row.proto)}</td><td>${esc(row.status_text || row.status)}</td>
      <td>${esc(row.client)}</td><td class="mono">${esc(row.target)}</td>
      <td>${row.duration_seconds == null ? "—" : formatDuration(row.duration_seconds)}</td><td>${bytes(row.bytes_up)} / ${bytes(row.bytes_down)}</td>
    </tr>`).join("") || '<tr><td colspan="8">暂无匹配的会话</td></tr>';
  }
  byId("export-logs").onclick = () => {
    const rows = [...byId("log-rows").querySelectorAll("tr")].filter((row) => !row.hidden);
    const csv = ["开始时间,账户,接入方式,结果,来源地址,目标,使用时长,上传,下载", ...rows.map((row) =>
      [...row.cells].map((cell) => `"${cell.textContent.replaceAll('"', '""')}"`).join(","))].join("\n");
    const link = document.createElement("a");
    link.href = URL.createObjectURL(new Blob(["\ufeff" + csv], { type: "text/csv;charset=utf-8" }));
    link.download = `adgate-sessions-${new Date().toISOString().slice(0, 10)}.csv`;
    link.click();
    URL.revokeObjectURL(link.href);
  };
  byId("user-search").oninput = users;
  byId("log-filter").oninput = logs;
  byId("ranking").onclick = e => {
    const button = e.target.closest("[data-name]");
    if (button) { selected = selected === button.dataset.name ? "" : button.dataset.name; users(); }
  };
  async function refresh() {
    if (busy || mine !== generation || document.hidden) return;
    busy = true;
    try {
      data = await api("/api/traffic");
      if (mine !== generation) return;
      const h = data.host;
      const today = data.daily.filter(r => r.day === data.dates[6]);
      const total = key => today.reduce((s,r) => s+r[key],0);
      const [up,down] = data.rates;
      byId("sample-time").textContent = `每 2 秒刷新 · 最近采样 ${new Date(data.at*1000).toLocaleTimeString()}`;
      byId("live-stats").innerHTML =
        stat("↑ 总上传速率",rate(up),"用户发往网关") + stat("↓ 总下载速率",rate(down),"网关发往用户") +
        stat("今日总流量",bytes(total("up")+total("down")),`↑ ${bytes(total("up"))}　↓ ${bytes(total("down"))}`) +
        stat("当前在线",new Set(data.active.map(r=>r.username)).size + " 人",data.active.length + " 个会话");
      byId("host-stats").innerHTML =
        stat("CPU 使用率",h.cpu == null ? "采样中" : h.cpu+"%",h.cores+" 核 · 1 分钟负载 "+h.load.toFixed(2)) +
        stat("内存使用率",pct(h.ram-h.available,h.ram),bytes(h.available)+" 可用 / "+bytes(h.ram)) +
        stat("交换空间",pct(h.swap-h.swap_free,h.swap),bytes(h.swap_free)+" 可用 / "+bytes(h.swap)) +
        stat("数据盘使用率",pct(h.disk-h.free,h.disk),bytes(h.free)+" 可用 / "+bytes(h.disk));
      byId("history-note").textContent = "连续采样始于 "+new Date(data.started*1000).toLocaleString("zh-CN",{timeZone:"Asia/Shanghai"})+"。此前按留存日志的断开日期补录，可能不完整。";
      users(); logs();
    } catch (error) {
      if (mine === generation) byId("sample-time").textContent = "更新失败，正在重试 · " + error.message;
    } finally { busy = false; }
  }
  state.timer = setInterval(refresh,2000);
  await refresh();
}

const RENDERERS = {
  overview: renderOverview,
  access: renderAccess,
  ad: renderAd,
  vpn: renderVpn,
  proxy: renderProxy,
  egress: renderEgress,
  "access-control": renderAccessControl,
  frp: renderFrp,
  users: renderUsers,
  logs: renderLogs,
};

async function go() {
  generation += 1;
  const mine = generation;
  clearInterval(state.timer);
  const page = (location.hash || "#/overview").replace("#/", "") || "overview";
  ensureShell();
  document.querySelectorAll("[data-page]").forEach((link) => {
    link.classList.toggle("active", link.dataset.page === page);
  });
  const found = PAGES.find(([id]) => id === page);
  document.getElementById("crumb").textContent = found ? found[1] : "总览";
  const content = document.getElementById("content");
  content.innerHTML = `<p class="muted">正在加载…</p>`;
  try {
    await (RENDERERS[page] || renderOverview)(content, mine);
  } catch (error) {
    if (mine === generation && document.getElementById("content")) {
      content.innerHTML = `<p class="banner bad">${esc(error.message)}</p>`;
    }
  }
}

async function boot() {
  if (!state.token) {
    showLogin();
    return;
  }
  try {
    await api("/api/me");
    if (!location.hash) location.replace("#/overview");
    await go();
  } catch {
    showLogin();
  }
}

window.addEventListener("hashchange", () => {
  if (state.token) go();
});

boot();

async function renderEgress(content, mine) {
  const data = await api("/api/egress");
  if (mine !== generation) return;
  const choices = [["", "跟随系统默认路由"], ...data.options.map(n =>
    [n.name, n.name + " · " + n.address + " → " + n.gateway])];
  if (!choices.some(([name]) => name === data.interface)) {
    choices.push([data.interface, data.interface + "（不可用）"]);
  }
  const current = data.options.find(n => n.name === data.active);
  content.innerHTML = `
    <article class="panel">
      <div class="panel-head"><h2>IPv4 出口网卡</h2>
        <span class="pill ${data.error ? "wait" : "ok"}">${data.error ? "需要检查" : "路由已生效"}</span>
      </div>
      ${data.error ? `<p class="banner bad">${esc(data.error)}</p>` :
        `<p class="banner">当前出口　<strong>${esc(data.active)}</strong>　${esc(current?.address)}　网关 ${esc(current?.gateway)}</p>`}
      ${data.probe ? `<div class="grid probe-grid">
        <article class="stat"><span>网关</span><b>${data.probe.gateway ? "可达" : "不可达"}</b></article>
        <article class="stat"><span>公网连通</span><b>${data.probe.internet ? "正常" : "失败"}</b><p class="hint">${data.probe.latency_ms != null ? data.probe.latency_ms + " ms" : "无响应"}</p></article>
        <article class="stat"><span>上游 DNS</span><b>${data.probe.dns ? "正常" : "失败"}</b><p class="hint">${esc((data.dns || []).join("、") || "网卡未提供")}</p></article>
      </div>` : ""}
      <p>已保存　${esc(data.interface || "跟随系统默认路由")}</p>
      <div class="form">${field("选择出口", "interface", data.interface, {options: choices})}</div>
      <p class="hint">适用于经 VPN 转发的 IPv4 流量、SOCKS5、HTTP 代理及网关自身的外连。保留系统路由的内网为 ${esc(data.lan || "未指定")}（ADGATE_LAN）。客户端直连流量不受影响。</p>
      <p class="hint">保存后立即应用，开机自动恢复。切换出口可能中断现有连接。探测结果显示通过当前出口的实际连通性，每 25 秒重试一次。</p>
      <div class="actions form-actions">
        <button class="primary" id="apply-egress">保存并应用</button>
        <button id="refresh-egress">刷新状态</button>
      </div>
    </article>`;
  content.querySelector("#refresh-egress").onclick = go;
  content.querySelector("#apply-egress").onclick = async (event) => {
    const button = event.currentTarget;
    const value = content.querySelector("select").value;
    if (value !== data.interface && !confirm("切换出口可能中断已有连接，确认应用？")) return;
    button.disabled = true;
    try {
      await api("/api/egress", {method: "PUT", body: {interface: value}});
      if (mine === generation) {
        await go();
        toast("出口配置已保存并应用");
      }
    } catch (error) {
      toast(error.message, true);
    } finally {
      button.disabled = false;
    }
  };
}

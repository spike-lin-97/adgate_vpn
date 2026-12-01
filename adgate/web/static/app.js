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

function textareaField(label, key, value, hint = "") {
  return `<label class="field field-wide"><span>${esc(label)}</span><textarea data-field="${esc(key)}" rows="9">${esc(value ?? "")}</textarea>${hint ? `<p class="hint">${esc(hint)}</p>` : ""}</label>`;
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
    const data = await api("/api/overview");
    if (mine !== generation) return;
    const socks = data.proxy.socks;
    const http = data.proxy.http;
    const warning = data.auth_mode === "ldap" && !data.ad_ready
      ? `<p class="banner">AD 还没配完整。用户现在无法通过域账户连接。</p>` : "";
    content.innerHTML = `
      ${warning}
      <div class="grid">
        <article class="stat"><span>认证</span><b>${data.auth_mode === "ldap" ? "AD / LDAP" : "本地账户"}</b></article>
        <article class="stat"><span>SOCKS5</span><b>${socks.running ? esc(socks.bound) : "未监听"}</b><p class="hint">${esc(socks.error || (socks.running ? "正在接受连接" : socks.configured))}</p></article>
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

function sessionTable(rows) {
  if (!rows.length) return `<p class="muted">现在没有转发中的连接。</p>`;
  const body = rows.map((row) => `<tr>
    <td>${esc(row.username)}</td><td>${esc(row.proto)}</td><td>${esc(row.client)}</td>
    <td class="mono">${esc(row.target)}</td><td>${row.bytes_up} / ${row.bytes_down}</td>
  </tr>`).join("");
  return `<div class="table-wrap"><table><thead><tr><th>账户</th><th>协议</th><th>来源</th><th>目标</th><th>上下行字节</th></tr></thead><tbody>${body}</tbody></table></div>`;
}

async function renderAccess(content) {
  const [settings, overview] = await Promise.all([api("/api/settings"), api("/api/overview")]);
  const portal = settings.portal;
  content.innerHTML = `
    <article class="panel">
      <h2>发给用户的地址</h2>
      <p class="hint">直连地址来自“对外地址”，留空时用浏览器访问后台时的主机名。穿透地址来自 frps 的公网主机和远程端口。</p>
      <p><a href="${esc(overview.endpoints.portal)}" target="_blank" rel="noreferrer">打开接入门户</a>
         · <a href="${esc(overview.endpoints.download)}">下载客户端</a></p>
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
      <p class="hint">推荐填写服务账户。服务端先搜索用户，再拿用户输入的密码做一次绑定，避免连续试密码把账户锁住。密码只交给域控，不写入数据库。</p>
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
  const [settings, overview] = await Promise.all([api("/api/settings"), api("/api/overview")]);
  const vpn = settings.vpn;
  const status = overview.vpn;
  const clients = status.clients || [];
  const rows = clients.map((client) => `<tr>
    <td>${esc(client.username)}</td><td>${esc(client.remote)}</td><td>${esc(client.vpn_ip)}</td>
    <td>${client.bytes_in} / ${client.bytes_out}</td><td>${esc(client.connected)}</td>
  </tr>`).join("");
  const service = status.running
    ? `<span class="pill ok">运行中 · PID ${status.pid}</span>`
    : `<span class="pill wait">${status.installed ? "服务未运行" : "等待安装系统服务"}</span>`;
  content.innerHTML = `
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
        ${field("全局流量走 VPN", "full_tunnel", vpn.full_tunnel, { kind: "check" })}
        ${textareaField("分流网段", "routes", vpn.routes, "关闭全局流量后生效，每行一个 IPv4 CIDR，例如 192.168.8.0/24")}
      </div>
      <div class="actions form-actions">
        <button class="primary" id="save-vpn" type="button">保存并生成配置</button>
        <a class="button" href="/download/adgate.ovpn">下载 .ovpn</a>
      </div>
      ${status.last_error ? `<p class="banner bad">${esc(status.last_error)}</p>` : ""}
      ${status.installed ? "" : `<p class="banner">配置已生成。首次启用系统 VPN 服务需要执行：<span class="mono">sudo sh scripts/install_openvpn_service.sh</span></p>`}
      ${status.installed ? `<p class="hint">修改 VPN 参数后执行 <span class="mono">sudo systemctl restart adgate-openvpn</span> 使系统服务载入新配置。</p>` : ""}
      <p class="hint">服务配置：${esc(status.config_path || "")}</p>
    </article>
    <article class="panel">
      <div class="panel-head"><h2>在线 VPN 用户</h2><span class="pill">${clients.length}</span></div>
      ${rows ? `<div class="table-wrap"><table><thead><tr><th>账户</th><th>来源</th><th>VPN 地址</th><th>收发字节</th><th>连接时间</th></tr></thead><tbody>${rows}</tbody></table></div>` : `<p class="muted">当前没有 VPN 用户在线。</p>`}
      <h2 class="section-title">OpenVPN 日志</h2>
      <pre>${esc((status.log_tail || []).join("\n"))}</pre>
    </article>`;
  content.querySelector("#save-vpn").onclick = async (event) => {
    const result = await saveSection("vpn", readFields(content.querySelector("#vpn-form")), event.currentTarget);
    if (result) renderVpn(content);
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

async function renderLogs(content) {
  const data = await api("/api/logs?limit=200");
  const rows = data.logs.map((row) => `<tr>
    <td>${new Date(row.started_at * 1000).toLocaleString()}</td>
    <td>${esc(row.username)}</td><td>${esc(row.proto)}</td><td>${esc(row.status)}</td>
    <td>${esc(row.client)}</td><td class="mono">${esc(row.target)}</td>
    <td>${row.bytes_up} / ${row.bytes_down}</td>
  </tr>`).join("");
  content.innerHTML = `
    <article class="panel">
      <h2>最近连接</h2>
      ${rows ? `<div class="table-wrap"><table><thead><tr><th>开始</th><th>账户</th><th>协议</th><th>结果</th><th>来源</th><th>目标</th><th>上下行</th></tr></thead><tbody>${rows}</tbody></table></div>` : `<p class="muted">还没有记录。</p>`}
    </article>`;
}

const RENDERERS = {
  overview: renderOverview,
  access: renderAccess,
  ad: renderAd,
  vpn: renderVpn,
  proxy: renderProxy,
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

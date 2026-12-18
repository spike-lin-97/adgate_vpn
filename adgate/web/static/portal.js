function esc(value) {
  return String(value ?? "").replace(/[&<>"']/g, (ch) => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;",
  }[ch]));
}

function card(item) {
  const ready = item.ready ? "可以连接" : "穿透未就绪";
  return `
    <article class="panel endpoint-card">
      <div class="panel-head">
        <h2>${esc(item.title)}</h2>
        <span class="pill ${item.ready ? "ok" : "wait"}">${ready}</span>
      </div>
      <p class="mono">${esc(item.proxy)}</p>
      <p class="hint">${esc(item.scope)}。链接里没有密码，连接时输入 AD 账户。</p>
      <div class="actions">
        <button type="button" data-copy="${esc(item.link)}">复制链接</button>
        <button type="button" data-copy="${esc(item.command)}">复制客户端命令</button>
      </div>
    </article>`;
}

async function load() {
  const response = await fetch("/api/public/info");
  const data = await response.json().catch(() => ({}));
  const title = document.getElementById("title");
  const notice = document.getElementById("notice");
  const list = document.getElementById("list");
  if (!response.ok) {
    title.textContent = "接入门户未开放";
    notice.textContent = data.detail || "请联系管理员。";
    return;
  }
  title.textContent = data.title || "AdGate 接入";
  notice.textContent = data.notice || "";
  const items = [...(data.endpoints.direct || []), ...(data.endpoints.public || [])];
  const vpn = data.vpn || {};
  const auth = data.auth_mode === "local"
    ? "当前服务端使用本地账户，联调时使用管理员发的本地用户名和密码。"
    : "使用你的 AD 账户和密码。不要把密码写进链接。";
  list.innerHTML = `
    <p class="banner">${esc(auth)}</p>
    <article class="panel quick-guide">
      <div class="panel-head"><h2>快速连接</h2><span class="pill ok">3 步完成</span></div>
      <ol>
        <li>下载 adgate.ovpn 配置。</li>
        <li>用 OpenVPN 客户端导入配置并连接。</li>
        <li>输入 AD 用户名和密码。</li>
      </ol>
      <details>
        <summary>按设备查看步骤</summary>
        <div class="device-help">
          <strong>Windows</strong><span>安装 OpenVPN Connect，导入配置后点击连接。</span>
          <strong>Android / iPhone</strong><span>安装 OpenVPN 客户端，从文件导入配置后连接。</span>
          <strong>Linux</strong><span>使用 NetworkManager 导入配置，或运行 openvpn 命令。</span>
        </div>
      </details>
    </article>
    <div class="endpoint-grid">${items.map(card).join("") || "<p class='muted'>还没有开放的代理端口。</p>"}</div>
    ${vpn.enabled ? `<article class="panel download-panel">
      <div class="panel-head"><h2>全设备 VPN</h2><span class="pill ${vpn.ready ? "ok" : "wait"}">${vpn.ready ? "可以连接" : "等待服务启动"}</span></div>
      <p class="mono">${esc(vpn.protocol)}://${esc(vpn.host || "未配置地址")}:${esc(vpn.port)}</p>
      <p class="hint">适用于 Windows、Linux、Android 和 iOS。安装 OpenVPN 客户端，导入配置，连接时输入 AD 账户和密码。</p>
      <div class="actions"><a class="button primary" href="${esc(vpn.download)}">下载 adgate.ovpn</a></div>
    </article>` : ""}
    <article class="panel download-panel">
      <h2>下载客户端</h2>
      <p class="hint">客户端只在你的电脑上监听，密码保存在这个进程里，用来向上游认证。</p>
      <div class="actions">
        <a class="button" href="${esc(data.endpoints.download)}">下载 adgate-client.py</a>
      </div>
    </article>`;
}

document.getElementById("portal").addEventListener("click", async (event) => {
  const button = event.target.closest("[data-copy]");
  if (!button || !navigator.clipboard) return;
  try {
    await navigator.clipboard.writeText(button.dataset.copy);
  } catch {
    return;
  }
  const old = button.textContent;
  button.textContent = "已复制";
  setTimeout(() => { button.textContent = old; }, 1000);
});

load().catch(() => {
  document.getElementById("title").textContent = "无法读取接入信息";
});

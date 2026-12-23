// The server sees a public landing page until the recipient acts. The code
// never travels as a query parameter or as a cookie.
export function clientLink(domain,code) {
  // The panel has its own port when port 443 belongs to the tunnel.
  const [,host,port]=/^([^:]*)(?::([1-9][0-9]{3,4}))?$/.exec(domain) ?? [];
  if (typeof domain!=="string" || typeof code!=="string" || !host || host.length>253 || !host.includes(".") ||
      port && (+port<1024 || +port>65535) || !/[a-z]/.test(host.split(".").at(-1)) ||
      host.split(".").some(s=>!s.length || s.length>63 || s.startsWith("-") || s.endsWith("-") || /[^a-z0-9-]/.test(s)) ||
      code.length!==43 || /[^A-Za-z0-9_-]/.test(code)) throw new Error("Проверьте домен панели и создайте ссылку заново.");
  return "https://"+domain+"/invite#"+code;
}

export function parseLink(href) {
  try {
    const {host:domain,hash} = new URL(href);
    const code = hash.slice(1);
    return href === clientLink(domain,code) ? {domain,code} : null;
  } catch { return null; }
}

export function androidIntent({domain,code}) {
  clientLink(domain,code);
  return "intent://profile/#Intent;scheme=protocolalpha;package=io.github.asofwar.protocolalpha;S.server="+domain+";S.code="+code+";end";
}

export async function redeem(ticket,send=fetch) {
  clientLink(ticket.domain,ticket.code);
  const response = await send("/claim",{
    method:"POST",headers:{"Content-Type":"text/plain"},body:ticket.code,
    redirect:"error",credentials:"omit",cache:"no-store",referrerPolicy:"no-referrer"
  });
  if (!response.ok || response.headers.get("Content-Type")!=="application/toml") {
    throw new Error("Не удалось получить профиль. Попросите новую ссылку.");
  }
  return response.blob();
}

function receive() {
  let ticket=parseLink(location.href);
  history.replaceState(null,"","/invite");
  const get = document.getElementById("collect");
  const app = document.getElementById("open-app");
  const description = document.getElementById("description");
  const result = document.getElementById("result");
  document.getElementById("provider").textContent = location.hostname;
  if (!ticket) {
    description.textContent="Откройте ссылку из сообщения целиком, включая часть после знака #.";
    return;
  }
  if (/Android/i.test(navigator.userAgent)) {
    app.href = androidIntent(ticket);
    app.hidden = false;
    get.classList.replace("primary","plain");
  }
  get.hidden = false;
  get.onclick = async () => {
    if (!ticket) return;
    const current = ticket;
    ticket=null;
    app.removeAttribute("href");
    app.hidden=get.hidden=true;
    result.textContent="Получаем настройки…";
    try {
      const profile = await redeem(current);
      const download = document.createElement("a");
      download.href=URL.createObjectURL(profile);
      download.download="alpha.toml";
      document.body.append(download);
      download.click();
      download.remove();
      setTimeout(()=>URL.revokeObjectURL(download.href),15000);
      description.textContent="Откройте файл alpha.toml в приложении Protocol Alpha.";
      result.textContent="Ссылка использована. Не пересылайте файл другим людям.";
    } catch (error) {
      description.textContent="Не удалось скачать настройки.";
      result.textContent=error instanceof TypeError ? "Проверьте интернет и запросите новую ссылку." : error.message;
    }
  };
}

if (typeof document!=="undefined" && document.getElementById("invitation")) receive();

import {escape as esc, size} from "./model.mjs";

const dayFormat = new Intl.DateTimeFormat("ru-RU",{day:"numeric",month:"short",timeZone:"UTC"});
const day = 86400;

export function summarize(report,period,created) {
  if (![1,7,30].includes(period)) throw new RangeError("period");
  const first = Math.floor(Math.max(report.since,created || 0)/day);
  const last = Math.floor(report.at/day);
  const rows = [];
  let sent = 0, received = 0;
  for (let index = Math.max(last + 1 - period,first); index <= last; index++) {
    const stamp = new Date(index*day*1000);
    const rx = report.days?.[index]?.received || 0;
    const tx = report.days?.[index]?.sent || 0;
    sent += tx;
    received += rx;
    rows.push({date:dayFormat.format(stamp), iso:stamp.toISOString().slice(0,10),rx,tx});
  }
  return {rows,sent,received};
}

export function dailyCsv(rows) {
  return "\uFEFFДата UTC;Получено в байтах;Отправлено в байтах\r\n" +
    rows.map(row => [row.iso,row.rx,row.tx].join(";")).join("\r\n") + "\r\n";
}

function bars(rows) {
  const peak = Math.max(1,...rows.map(row => row.tx + row.rx));
  const step = 336 / rows.length;
  const width = Math.min(35,step*.72);
  const line = y => `<path class="gridline" d="M 0 ${y}h336"/>`;
  const items = rows.map((row,index) => {
    const rx = 112 * row.rx / peak, tx = 112 * row.tx / peak;
    const x = step * index + (step - width)/2;
    const block = (kind,y,h) => `<rect class="${kind}" x="${x}" y="${y}" width="${width}" height="${h}" rx="${Math.min(3,h/3)}"/>`;
    return `<g><title>${esc(row.date)} · ↓ ${size(row.rx)} · ↑ ${size(row.tx)}</title>
      ${block("rx",116-rx,rx)}${block("tx",116-rx-tx,tx)}</g>`;
  });
  return `<svg aria-hidden="true" viewBox="0 0 336 120" class="daily-chart">${[4,60,116].map(line).join("")}${items.join("")}</svg>`;
}

export function historyView(report,period,created) {
  const {rows,sent,received} = summarize(report,period,created);
  if (!rows.length || !report.days) return '<p class="foot">По этому профилю ещё нет замеров.</p><button id="daily-back" class="wide plain">К профилю</button>';
  const range = rows.length === 1 ? rows[0].date : rows[0].date + " — " + rows.at(-1).date;
  const note = rows.length < period ? " Показаны дни с начала учёта." : "";
  const stats = (name,caption,bytes) => `<div><span class="${name}">${caption}</span><strong>${size(bytes)}</strong></div>`;
  return `<section class="group daily">
    <span>${esc(range)} · UTC</span>
    <strong>${size(sent + received)}</strong>
    ${rows.length > 1 ? bars(rows) : ""}
    <div class="daily-summary">${stats("rx","↓ Получено",received)}${stats("tx","↑ Отправлено",sent)}</div>
    </section>
    <p class="foot">Сегодняшний день ещё не закончился.${note}</p>
    <div class="daily-actions"><button class="plain" id="daily-back">К профилю</button><button class="plain" id="daily-export">Скачать CSV</button></div>
    ${rows.length === 1 ? "" : `<div class="group daily-list"><table><caption class="sr">Трафик по дням UTC</caption>
      <thead><tr><th>День</th><th>Получено</th><th>Отправлено</th></tr></thead>
      <tbody>${rows.slice().reverse().map(row => `<tr><th scope="row">${esc(row.date)}</th><td>${size(row.rx)}</td><td>${size(row.tx)}</td></tr>`).join("")}</tbody>
      </table></div>`}
    `;
}

import test from "node:test";
import assert from "node:assert/strict";
import {dailyCsv, summarize, historyView} from "../../crates/alpha-cli/src/admin/web/history.mjs";

const today = 20000;
const day = 86400;
const report = {at:today*day+20,since:(today-40)*day,days:{
  19970:{sent:100000,received:10},
  19971:{sent:1000,received:2},
  19993:{sent:100,received:200},
  19994:{sent:10,received:1},
  20000:{sent:1,received:12},
  20001:{sent:100000,received:10}
}};

test("windows use UTC midnight and exactly the selected days", () => {
  for (const [period,sent,received] of [[1,1,12],[7,11,13],[30,1111,215]]) {
    const summary=summarize(report,period);
    assert.equal(summary.rows.length,period);
    assert.equal(summary.sent,sent);
    assert.equal(summary.received,received);
  }
  assert.throws(()=>summarize(report,99),RangeError);
  const rows = summarize(report,30,report.at-30).rows;
  assert.deepEqual(rows.map(item=>item.iso),["2024-10-03","2024-10-04"]);
  assert.equal(rows[0].tx,0);
  assert.equal(dailyCsv(rows),"\uFEFFДата UTC;Получено в байтах;Отправлено в байтах\r\n2024-10-03;0;0\r\n2024-10-04;12;1\r\n");
});

test("render handles no sample and an entirely idle period", () => {
  assert.match(historyView({...report,days:null},30),/нет замеров/);
  const view=historyView({...report,days:{}},7);
  assert.equal(view.match(/scope="row"/g).length,7);
  assert.doesNotMatch(view,/NaN|Infinity|style=/);
  assert.match(historyView(report,30,report.at),/с начала учёта/);
  assert.doesNotMatch(historyView(report,1),/<table/);
});

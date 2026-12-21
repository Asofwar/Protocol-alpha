import assert from "node:assert/strict";
import test from "node:test";
import {sessionsView, confirmRevoke} from "../../crates/alpha-cli/src/admin/web/access.mjs";

const current = {current:true, id:"never-show", created:1798083900, device:"iPhone", idle:15};
test("the current device has no revoke control or public identifier on screen", () => {
  const view = sessionsView([current]);
  assert.match(view,/Этот сеанс/);
  assert.doesNotMatch(view,/data-revoke|never-show/);
});

test("other sessions show activity and allow targeted or bulk revocation", () => {
  const view = sessionsView([current,{...current, current:false, device:"<unsafe>", id:"remote", idle:751}]);
  assert.match(view,/12 мин назад/);
  assert.match(view,/data-revoke="remote"/);
  assert.match(view,/data-revoke="others"/);
  assert.doesNotMatch(view,/<unsafe>|never-show/);
  assert.match(confirmRevoke("remote")[1],/data-end="remote"/);
  assert.match(confirmRevoke("others")[1],/data-end="others"/);
});

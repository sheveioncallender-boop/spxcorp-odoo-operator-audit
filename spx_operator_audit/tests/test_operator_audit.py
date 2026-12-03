import re
from functools import partial
from types import SimpleNamespace
from unittest.mock import patch

from lxml import html

from odoo import fields
from odoo.addons.mail.tools.discuss import Store
from odoo.exceptions import AccessError
from odoo.tests import HttpCase, tagged
from odoo.tests.common import HOST

from ..models.activity import connection_ip, request_source
from ..models.identity import session_digest


@tagged("post_install", "-at_install")
class TestOperatorAudit(HttpCase):
    def _browser(self):
        # Keep both authenticated sessions alive when opening a second browser.
        self.session = None
        session = self.authenticate("admin", "admin")
        page = self.url_open("/odoo").text
        token = re.search(r'csrf_token:\s*"([^"]+)"', page)
        self.assertTrue(token, "Odoo web client should provide its CSRF token")
        return session, token.group(1)

    def _use(self, browser):
        self.session, self.csrf = browser
        self.opener.cookies.set("session_id", self.session.sid, path="/", domain=HOST)

    def _rpc(self, url, params):
        return self.url_open(url, json={"jsonrpc": "2.0", "method": "call", "id": 1, "params": params}).json()

    def _operator(self, route, **params):
        result = self._rpc("/spx_operator/" + route, {"csrf_token": self.csrf, **params} if route != "state" else {})
        self.assertNotIn("error", result, str(result.get("error", {}).get("data", {}).get("message")))
        return result["result"]

    def _record(self, method, args):
        return self._rpc("/web/dataset/call_kw/res.partner.category/" + method, {
            "model": "res.partner.category", "method": method, "args": args, "kwargs": {},
        })

    def _fresh_login(self):
        admin = self.env.ref("base.user_admin")
        admin.password = "shared-login-test-only"
        self.url_open("/web/session/logout", allow_redirects=False)
        login = html.fromstring(self.url_open("/web/login").text)
        token = login.xpath("//input[@name='csrf_token']/@value")[0]
        response = self.url_open("/web/login", data={
            "login": admin.login, "password": "shared-login-test-only", "csrf_token": token,
        }, allow_redirects=False)
        self.assertIn(response.status_code, (302, 303))
        self.csrf = re.search(r'csrf_token:\s*"([^"]+)"', self.url_open("/odoo").text).group(1)

    def _configure(self):
        self._use(self._browser())
        self._operator("manage", action="setup", owner_pin="65432109")
        self._operator("manage", action="add", owner_pin="65432109", name="Operator A", new_pin="87654321")
        result = self._operator("manage", action="add", owner_pin="65432109", name="Operator B", new_pin="12345678")
        return [op["id"] for op in result["operators"]]

    def test_01_installation_check_rolls_back(self):
        self._use(self._browser())
        before = self.env["spx.audit.event"].sudo().search_count([])
        self.assertTrue(self._operator("check")["passed"])
        self.assertFalse(self._operator("state")["configured"])
        self.assertEqual(self.env["spx.audit.event"].sudo().search_count([]), before)
        self.assertFalse(self.env["res.partner.category"].search([("name", "=", "Operator Audit switch check")]))

    def test_02_independent_sessions_and_switch(self):
        a, b = self._configure()
        first = (self.session, self.csrf)
        self._operator("manage", action="enable", owner_pin="65432109")
        second = self._browser()
        self._use(second)
        blocked = self._record("create", [[{"name": "Should be blocked"}]])
        self.assertTrue(blocked["error"]["data"]["name"].endswith("OperatorRequired"))
        self._operator("identify", operator_id=b, pin="12345678")
        self._use(first)
        self.assertFalse(self._operator("state")["operator"])
        self._operator("identify", operator_id=a, pin="87654321")
        record_id = self._record("create", [[{"name": "Audit test record"}]])["result"][0]
        self._use(second)
        self.assertTrue(self._record("write", [[record_id], {"name": "B edited"}])["result"])
        self._use(first)
        self.assertEqual(self._operator("state")["operator"], "Operator A")
        self._operator("lock")
        self.assertIn("error", self._record("unlink", [[record_id]]))
        self._operator("identify", operator_id=b, pin="12345678")
        self.assertTrue(self._record("unlink", [[record_id]])["result"])
        events = self.env["spx.audit.event"].sudo().search([
            ("model_name", "=", "res.partner.category"), ("record_id", "=", record_id),
        ], order="id")
        self.assertEqual([(e.operation, e.operator_name) for e in events],
                         [("create", "Operator A"), ("write", "Operator B"), ("unlink", "Operator B")])
        self.assertEqual(events.mapped("user_id"), self.env.ref("base.user_admin"))

    def test_03_trial_revocation_and_owner_auth(self):
        a, _ = self._configure()
        first = self.session, self.csrf
        separate = self._browser()
        self._use(first)
        self._operator("identify", operator_id=a, pin="87654321")
        self.assertTrue(self._operator("state")["trial"])
        self._use(separate)
        self.assertFalse(self._operator("state")["trial"])
        self.assertIn("result", self._record("create", [[{"name": "Unenrolled browser"}]]))
        self.assertIn("error", self._operator("manage", action="reset", owner_pin="111111", operator_id=a, new_pin="888888"))
        self._operator("manage", action="reset", owner_pin="65432109", operator_id=a, new_pin="888888")
        self._use(first)
        self.assertFalse(self._operator("state")["operator"])
        self.assertIn("error", self._operator("identify", operator_id=a, pin="87654321"))
        self.assertEqual(self._operator("identify", operator_id=a, pin="888888")["operator"], "Operator A")
        self._operator("manage", action="archive", owner_pin="65432109", operator_id=a)
        self.assertFalse(self._operator("state")["operator"])
        self.assertNotIn(a, [op["id"] for op in self._operator("state")["operators"]])
        self._operator("lock", end_trial=True)
        self.assertFalse(self._operator("state")["trial"])

    def test_04_pin_throttle_and_private_models(self):
        a, _ = self._configure()
        self.assertIn("error", self._rpc("/spx_operator/identify", {"operator_id": a, "pin": "87654321"}))
        for _attempt in range(5):
            self.assertIn("error", self._operator("identify", operator_id=a, pin="000000"))
        self.assertIn("error", self._operator("identify", operator_id=a, pin="87654321"))
        rec = self.env["spx.audit.operator"].sudo().browse(a)
        self.assertNotEqual(rec.pin_hash, "87654321")
        self.assertGreater(rec.retry_after, fields.Datetime.now())
        for model in ("spx.audit.event", "spx.audit.account", "spx.audit.operator", "spx.audit.binding"):
            with self.assertRaises(AccessError):
                self.env[model].sudo().create({})
        self.assertIn("error", self._rpc("/web/dataset/call_kw", {
            "model": "spx.audit.operator", "method": "search_read", "args": [[]], "kwargs": {"fields": ["pin_hash"]},
        }))

    def test_05_source_separation_and_rollback(self):
        self._configure()
        self._operator("manage", action="enable", owner_pin="65432109")
        for path, source in [
            ("/immortelle_bridge/v1/sample/order", "woocommerce"), ("/json/2/sale.order/create", "api"),
            ("/shop/checkout", "website"), ("/pos/ui", "pos"), ("/web/login", "ignore"),
        ]:
            req = SimpleNamespace(httprequest=SimpleNamespace(path=path), session=SimpleNamespace(uid=2))
            self.assertEqual(request_source(req), source)
        self.assertEqual(session_digest("x" * 42 + "a"), session_digest("x" * 42 + "b"))
        self.assertNotEqual(session_digest("a" * 64), session_digest("b" * 64))
        account = self.env["spx.audit.account"]
        account._forget_actor()
        tag = self.env["res.partner.category"].create({"name": "Background test"})
        event = self.env["spx.audit.event"].sudo().search([("model_name", "=", tag._name), ("record_id", "=", tag.id)])
        self.assertEqual(event.source, "background")
        self.assertFalse(event.operator_name)
        self.assertFalse(event.ip_address)
        with self.assertRaises(RuntimeError), self.env.cr.savepoint():
            tag.write({"name": "Rolled back"})
            raise RuntimeError("Rollback test")
        self.assertEqual(tag.name, "Background test")
        self.assertEqual(self.env["spx.audit.event"].sudo().search_count([("model_name", "=", tag._name), ("record_id", "=", tag.id)]), 1)

    def test_06_settings_and_action_buttons(self):
        a, _ = self._configure()
        self._operator("manage", action="enable", owner_pin="65432109")

        def parameter(value):
            return self._rpc("/web/dataset/call_kw", {
                "model": "ir.config_parameter", "method": "set_param",
                "args": ["spx_operator_audit.test_setting", value], "kwargs": {},
            })

        self.assertTrue(parameter("test-before-pin")["error"]["data"]["name"].endswith("OperatorRequired"))
        self._operator("identify", operator_id=a, pin="87654321")
        self.assertIn("result", parameter("test-sensitive-field-value"))
        item = self.env["ir.config_parameter"].sudo().search([("key", "=", "spx_operator_audit.test_setting")])
        event = self.env["spx.audit.event"].sudo().search([
            ("model_name", "=", item._name), ("record_id", "=", item.id), ("operation", "=", "create"),
        ])
        self.assertEqual(event.operator_name, "Operator A")
        self.assertNotIn("test-sensitive", event.record_name)
        self.assertNotIn("test-sensitive", event.changed_fields)
        rid = self._record("create", [[{"name": "Archive demonstration"}]])["result"][0]
        button = self._rpc("/web/dataset/call_button", {
            "model": "res.partner.category", "method": "action_archive", "args": [[rid]], "kwargs": {},
        })
        self.assertIn("result", button, button.get("error", {}).get("data", {}).get("message"))
        button_event = self.env["spx.audit.event"].sudo().search([
            ("model_name", "=", "res.partner.category"), ("record_id", "=", rid), ("operation", "=", "button"),
        ])
        self.assertEqual((button_event.operator_name, button_event.method_name), ("Operator A", "action_archive"))

    def test_07_new_custom_model_is_covered_automatically(self):
        self.addCleanup(self.registry.reset_changes)
        custom = self.env["ir.model"].create({"name": "Audit custom record", "model": "x_spx_audit_example", "state": "manual"})
        # Give the test account its normal ORM permission to use the new model.
        self.env["ir.model.access"].create({
            "name": "Audit custom test access", "model_id": custom.id, "group_id": self.env.ref("base.group_system").id,
            "perm_read": True, "perm_write": True, "perm_create": True, "perm_unlink": True,
        })
        a, _ = self._configure()
        self._operator("manage", action="enable", owner_pin="65432109")
        params = {"model": custom.model, "method": "create", "args": [[{"x_name": "Sample custom job"}]], "kwargs": {}}
        blocked = self._rpc("/web/dataset/call_kw", params)
        self.assertTrue(blocked["error"]["data"]["name"].endswith("OperatorRequired"))
        self._operator("identify", operator_id=a, pin="87654321")
        record_id = self._rpc("/web/dataset/call_kw", params)["result"][0]
        event = self.env["spx.audit.event"].sudo().search([("model_name", "=", custom.model), ("record_id", "=", record_id)])
        self.assertEqual((event.operator_name, event.operation), ("Operator A", "create"))

    def test_08_chatter_keeps_the_operator_for_each_message(self):
        admin = self.env.ref("base.user_admin")
        contact = self.env["res.partner"].with_user(admin).create({"name": "Chatter shift test"})
        original = contact.message_post(body="Before staff identification", subtype_xmlid="mail.mt_note")
        a, b = self._configure()
        self._operator("identify", operator_id=a, pin="87654321")
        result = self._rpc("/web/dataset/call_kw", {
            "model": "res.partner", "method": "write", "args": [[contact.id], {"name": "Updated by first shift"}],
            "kwargs": {},
        })
        self.assertTrue(result.get("result"), result.get("error"))
        tracked = self.env["mail.message"].search([
            ("model", "=", contact._name), ("res_id", "=", contact.id), ("tracking_value_ids", "!=", False),
        ])
        self.assertEqual(len(tracked), 1)

        self._operator("identify", operator_id=b, pin="12345678")
        posted = self._rpc("/mail/message/post", {
            "thread_model": contact._name, "thread_id": contact.id,
            "post_data": {"body": "Second shift note", "subtype_xmlid": "mail.mt_note"},
        })
        self.assertNotIn("error", posted, posted.get("error"))
        note = self.env["mail.message"].browse(posted["result"]["message_id"])
        immediate = {m["id"]: m for m in posted["result"]["store_data"]["mail.message"]}
        self.assertEqual(immediate[note.id]["spx_operator_name"], "Operator B")

        self._operator("lock", end_trial=True)
        result = self._rpc("/mail/thread/messages", {"thread_model": contact._name, "thread_id": contact.id})
        self.assertNotIn("error", result, result.get("error"))
        history = {m["id"]: m for m in result["result"]["data"]["mail.message"]}
        self.assertEqual(history[tracked.id]["spx_operator_name"], "Operator A")
        self.assertEqual(history[note.id]["spx_operator_name"], "Operator B")
        self.assertFalse(history[original.id]["spx_operator_name"])
        self.assertEqual((tracked | note).mapped("author_id"), admin.partner_id)
        public_store = Store(bus_channel=self.env.ref("base.public_user")).add(note.sudo()).get_result()
        self.assertNotIn("spx_operator_name", public_store["mail.message"][0])

    def test_09_history_requires_matching_creation_and_author(self):
        admin = self.env.ref("base.user_admin")
        contact = self.env["res.partner"].create({"name": "History evidence test"})
        messages = self.env["mail.message"].create([
            {"model": contact._name, "res_id": contact.id, "message_type": kind, "author_id": partner.id}
            for kind, partner in [("notification", admin.partner_id), ("comment", admin.partner_id),
                                  ("comment", contact), ("email", admin.partner_id), ("comment", admin.partner_id)]
        ])
        dated, edited, other_author, incoming, ambiguous = messages
        evidence = self.env["spx.audit.event"]._internal()
        for msg, operation, operator in [
            (dated, "create", "Previous shift"), (edited, "write", "Previous shift"),
            (other_author, "create", "Previous shift"), (incoming, "create", "Previous shift"),
            (ambiguous, "create", "First shift"), (ambiguous, "create", "Another shift"),
        ]:
            evidence.create({"source": "operator", "operation": operation, "model_name": "mail.message",
                             "record_id": msg.id, "record_name": "History test", "user_id": admin.id,
                             "operator_name": operator})
        self.assertEqual(messages.mapped("spx_operator_name"), ["Previous shift", False, False, False, False])

    def test_10_native_login_prompts_again_after_logout(self):
        a, b = self._configure()
        # Installing/upgrading or refreshing a pre-existing session must not
        # interrupt an employee who is already working.
        self.url_open("/odoo")
        self.assertFalse(self._operator("state")["prompt_on_login"])
        self.assertIn("result", self._record("create", [[{"name": "Existing session"}]]))
        self._operator("identify", operator_id=a, pin="87654321")
        self.assertFalse(self._operator("state")["prompt_on_login"])

        self._fresh_login()
        state = self._operator("state")
        self.assertTrue(state["prompt_on_login"])
        self.assertTrue(state["login_required"])
        self.assertFalse(state["enabled"])
        self.assertFalse(state["operator"])
        self.assertEqual({op["id"] for op in state["operators"]}, {a, b})
        self._operator("dismiss_prompt")
        self.assertTrue(self._operator("state")["prompt_on_login"])
        self._operator("lock", end_trial=True)
        self.assertIn("error", self._record("create", [[{"name": "Read-only session"}]]))
        identified = self._operator("identify", operator_id=b, pin="12345678")
        self.assertEqual(identified["operator"], "Operator B")
        self.assertFalse(identified["prompt_on_login"])
        self.url_open("/odoo")
        self.assertEqual(self._operator("state")["operator"], "Operator B")
        self.assertTrue(self._record("create", [[{"name": "First signed-in change"}]])["result"])
        self.assertTrue(self._record("create", [[{"name": "Second signed-in change"}]])["result"])

    def test_11_login_picker_on_desktop_and_phone(self):
        self._configure()
        # HttpCase's synthetic browser authentication skips native web login.
        # Supply its post-authentication marker; test_10 exercises the real form.
        browser_login = partial(self.authenticate, session_extra={"spx_operator_new_login": self.env.ref("base.user_admin").id})
        for size in ("1280x800", "390x844"):
            with self.subTest(viewport=size), patch.object(self, "authenticate", browser_login):
                self.browser_size = size
                self.browser_js("/odoo", """
                    const form = document.getElementById('spx_operator_identify');
                    const select = form.querySelector('select');
                    const pin = form.querySelector('input');
                    if (select.value || !form.textContent.includes('Choose your name')) {
                        throw Error('The login picker must require an explicit name selection');
                    }
                    const bounds = form.getBoundingClientRect();
                    if (bounds.left < 0 || bounds.right > window.innerWidth + 1) {
                        throw Error('The operator form exceeds the viewport');
                    }
                    select.value = [...select.options].find(op => op.text === 'Operator B').value;
                    select.dispatchEvent(new Event('change', { bubbles: true }));
                    if (document.activeElement !== pin || pin.type !== 'password' || pin.inputMode !== 'numeric') {
                        throw Error('Selecting a name should focus the masked numeric PIN field');
                    }
                    const done = new MutationObserver(() => {
                        const badge = document.querySelector('[aria-label="Choose or switch staff operator"]');
                        if (!form.isConnected && badge?.textContent.includes('Operator B')) {
                            done.disconnect();
                            console.log('test successful');
                        }
                    });
                    done.observe(document.body, { subtree: true, childList: true, characterData: true });
                    pin.value = '12345678';
                    pin.dispatchEvent(new Event('input', { bubbles: true }));
                    form.requestSubmit();
                """, ready="!!document.getElementById('spx_operator_identify')", login="admin")

    def test_12_master_password_recovery_rotation_and_audit(self):
        a, _ = self._configure()
        first = self.session, self.csrf
        new = "isolated test passphrase one"
        rotated = "isolated test passphrase two"
        self.assertFalse(self._operator("state")["has_master"])
        self.assertIn("error", self._operator("master_password", current="111111", password=new))
        self.assertTrue(self._operator("master_password", current="65432109", password=new)["has_master"])
        self.assertIn("error", self._operator("recover", password="incorrect test phrase"))
        self.assertEqual(self._operator("recover", password=new)["operator"], "Owner recovery")
        rid = self._record("create", [[{"name": "Owner recovery test change"}]])["result"][0]
        event = self.env["spx.audit.event"].sudo().search([("model_name", "=", "res.partner.category"), ("record_id", "=", rid)])
        self.assertEqual((event.source, event.operator_name), ("owner", "Owner recovery"))
        self.assertNotIn("error", self._operator("manage", action="reset", owner_pin="", operator_id=a, new_pin="888999"))
        self.assertNotIn("error", self._operator("manage", action="owner_pin", owner_pin="", new_pin="112233"))
        second = self._browser()
        self._use(second)
        self.assertFalse(self._operator("state")["recovery"])
        self.assertIn("error", self._operator("master_password", current="112233", password=rotated))
        self.assertTrue(self._operator("master_password", current=new, password=rotated)["has_master"])
        self._use(first)
        self.assertFalse(self._operator("state")["recovery"])
        self.assertIn("error", self._operator("manage", action="list", owner_pin=""))
        self.assertIn("error", self._operator("recover", password=new))
        self.assertTrue(self._operator("recover", password=rotated)["recovery"])
        self._operator("lock")
        self.assertFalse(self._operator("state")["recovery"])
        self.assertEqual(self._operator("identify", operator_id=a, pin="888999")["operator"], "Operator A")

    def test_13_master_password_throttling_and_private_storage(self):
        self._configure()
        password = "disposable test passphrase"
        self._operator("master_password", current="65432109", password=password)
        for _ in range(5):
            self.assertIn("error", self._operator("recover", password="incorrect test password"))
        self.assertIn("error", self._operator("recover", password=password))
        master = self.env["spx.audit.recovery"].sudo().search([])
        self.assertNotEqual(master.pin_hash, password)
        self.assertGreater(master.retry_after, fields.Datetime.now())
        self.assertIn("error", self._rpc("/spx_operator/recover", {"password": password}))
        self.assertIn("error", self._rpc("/web/dataset/call_kw", {
            "model": "spx.audit.recovery", "method": "search_read", "args": [[]], "kwargs": {"fields": ["pin_hash", "generation"]},
        }))

    def test_14_staff_forms_and_master_password_on_phone(self):
        self._configure()
        self.browser_size = "390x844"
        action = self.env.ref("spx_operator_audit.action_staff")
        self.browser_js(f"/odoo/action-{action.id}", """
            (async () => {
                const find = (selector) => document.querySelector(selector);
                const until = async (condition) => {
                    while (!condition()) { await new Promise(requestAnimationFrame); }
                };
                const fill = (selector, value) => {
                    const input = find(selector);
                    input.value = value;
                    input.dispatchEvent(new Event(input.tagName === 'SELECT' ? 'change' : 'input', { bubbles: true }));
                };
                const section = (name) => [...document.querySelectorAll('nav[aria-label="Operator management"] button')]
                    .find(button => button.textContent.trim() === name).click();
                const submit = () => find('.card form, form.card').requestSubmit();
                fill('#spx_staff_name', 'Layout operator');
                fill('#spx_new_pin', '675432');
                fill('#spx_confirm_pin', '600000');
                fill('#spx_owner_authorize', '65432109');
                submit();
                await until(() => find('[role="alert"]')?.textContent.includes('match'));
                if (!find('#spx_staff_name').value || !find('#spx_new_pin').value) {
                    throw Error('A confirmation mismatch erased the current form');
                }
                fill('#spx_confirm_pin', '675432');
                submit();
                await until(() => find('[role="status"]')?.textContent.includes('Layout operator'));
                section('Change operator PIN');
                await until(() => find('#spx_reset_staff'));
                const operator = [...find('#spx_reset_staff').options].find(option => option.text === 'Layout operator');
                fill('#spx_reset_staff', operator.value);
                fill('#spx_new_pin', '456789');
                fill('#spx_confirm_pin', '456789');
                fill('#spx_owner_authorize', '65432109');
                submit();
                await until(() => find('[role="status"]')?.textContent.includes('PIN changed'));
                section('Recovery');
                await until(() => find('#spx_master_new'));
                for (const field of document.querySelectorAll('.card input')) {
                    const bounds = field.getBoundingClientRect();
                    if (bounds.left < 0 || bounds.right > innerWidth + 1 || field.type !== 'password') {
                        throw Error('Recovery fields must be masked and fit on the phone');
                    }
                }
                fill('#spx_master_current', '65432109');
                fill('#spx_master_new', 'temporary layout test password');
                fill('#spx_master_confirm', 'temporary layout test password');
                submit();
                await until(() => find('[role="status"]')?.textContent.includes('Master password saved'));
                console.log('test successful');
            })();
        """, ready="!!document.getElementById('spx_staff_name')", login="admin")

    def test_15_recovery_from_login_picker(self):
        self._configure()
        self._operator("master_password", current="65432109", password="temporary browser test password")
        browser_login = partial(self.authenticate, session_extra={"spx_operator_new_login": self.env.ref("base.user_admin").id})
        with patch.object(self, "authenticate", browser_login):
            self.browser_js("/odoo", """
                (async () => {
                    const popup = document.getElementById('spx_operator_identify').closest('[role="dialog"]');
                    const waitFor = async (condition, message) => {
                        const deadline = performance.now() + 8000;
                        while (!condition() && performance.now() < deadline) {
                            await new Promise(resolve => setTimeout(resolve, 30));
                        }
                        if (!condition()) {
                            throw Error(message + ': ' + popup.innerText);
                        }
                    };
                    if (!popup.querySelector('a[href="/web/session/logout"]') || popup.querySelector('.btn-close')) {
                        throw Error('A fresh login must offer identification or sign-out');
                    }
                    [...popup.querySelectorAll('button')].find(b => b.textContent.trim() === 'Use master password').click();
                    await waitFor(() => popup.querySelector('#spx_recovery_password'), 'Cannot open owner recovery');
                    const password = popup.querySelector('#spx_recovery_password');
                    password.value = 'temporary browser test password';
                    password.dispatchEvent(new Event('input', { bubbles: true }));
                    popup.querySelector('form').requestSubmit();
                    await waitFor(() => !popup.isConnected, 'Recovery dialog did not finish');
                    await waitFor(() => document.querySelector('[aria-label="Choose or switch staff operator"]')
                        ?.textContent.includes('Owner recovery'), 'Missing recovery attribution');
                    console.log('test successful');
                })();
            """, ready="!!document.getElementById('spx_operator_identify')", login="admin")

    def test_16_recover_with_no_active_operators(self):
        self._use(self._browser())
        self._operator("manage", action="setup", owner_pin="65432109")
        self._operator("master_password", current="65432109", password="temporary recovery test password")
        self._fresh_login()
        state = self._operator("state")
        self.assertTrue(state["prompt_on_login"])
        self.assertEqual(state["operators"], [])
        self.assertIn("error", self._record("create", [[{"name": "No active operator"}]]))
        self.assertTrue(self._operator("recover", password="temporary recovery test password")["recovery"])
        result = self._operator("manage", action="add", owner_pin="", name="New staff", new_pin="123456")
        self.assertEqual([op["name"] for op in result["operators"]], ["New staff"])

    def test_17_ip_on_staff_sign_in_changes_actions_and_recovery(self):
        first, _ = self._configure()
        events = self.env["spx.audit.event"].sudo()
        self._operator("identify", operator_id=first, pin="87654321")
        tag = self._record("create", [[{"name": "IP audit test"}]])["result"][0]
        self._rpc("/web/dataset/call_button", {
            "model": "res.partner.category", "method": "action_archive", "args": [[tag]], "kwargs": {},
        })
        self._operator("master_password", current="65432109", password="isolated IP audit test password")
        self._operator("recover", password="isolated IP audit test password")
        self.assertIn("result", self._record("write", [[tag], {"name": "Owner IP audit test"}]))
        for source, operation, operator, record in (
            ("operator", "sign_in", "Operator A", "Operator signed in"),
            ("operator", "create", "Operator A", "IP audit test"),
            ("operator", "button", "Operator A", None),
            ("owner", "manage", False, "Master password set"),
            ("owner", "sign_in", False, "Owner recovery started"),
            ("owner", "write", "Owner recovery", "Owner IP audit test"),
        ):
            domain = [("source", "=", source), ("operation", "=", operation), ("operator_name", "=", operator)]
            domain += [("record_name", "=", record)] if record else [("record_id", "=", tag)]
            event = events.search(domain, limit=1)
            self.assertTrue(event, (source, operation))
            self.assertEqual(event.ip_address, HOST)

    def test_18_ip_is_request_specific_and_scoped_to_staff(self):
        self.assertEqual(connection_ip("2001:db8:0:0:0:0:0:19"), "2001:db8::19")
        for invalid in (None, "", "unknown", "198.51.100.1, 192.0.2.4", "192.0.2.1:8080"):
            self.assertFalse(connection_ip(invalid))
        events = self.env["spx.audit.event"]._internal()
        earlier = events.create({"source": "operator", "operation": "write", "record_name": "Earlier event"})
        req = SimpleNamespace(db=self.env.cr.dbname, env=self.env, session=SimpleNamespace(uid=self.env.uid),
                              httprequest=SimpleNamespace(remote_addr="2001:db8::19", path="/web/dataset/call_kw"))
        with patch("odoo.addons.spx_operator_audit.models.activity.request", req):
            def record(source):
                return events.create({"source": source, "operation": "write", "record_name": "Request IP test"})

            self.assertEqual(record("pos").ip_address, "2001:db8::19")
            original = record("operator")
            req.httprequest.remote_addr = "192.0.2.24"
            self.assertEqual(record("operator").ip_address, "192.0.2.24")
            self.assertEqual(original.ip_address, "2001:db8::19")
            for source in ("background", "woocommerce", "website", "api", "service"):
                self.assertFalse(record(source).ip_address)
            req.httprequest.path = "/pos-self-order/"
            self.assertFalse(record("pos").ip_address)
            req.httprequest.path = "/pos/ui"
            req.session.uid = None
            self.assertFalse(record("pos").ip_address)
        self.assertFalse(earlier.ip_address)

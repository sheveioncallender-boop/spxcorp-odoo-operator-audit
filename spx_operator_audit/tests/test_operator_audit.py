import re
from types import SimpleNamespace

from lxml import html

from odoo import fields
from odoo.addons.mail.tools.discuss import Store
from odoo.exceptions import AccessError
from odoo.tests import HttpCase, tagged
from odoo.tests.common import HOST

from ..models.activity import request_source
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
        admin = self.env.ref("base.user_admin")
        admin.password = "shared-login-test-only"
        a, b = self._configure()
        self.assertTrue(self._operator("state")["prompt_on_login"])
        self.assertTrue(self._operator("dismiss_prompt"))
        self.assertFalse(self._operator("state")["prompt_on_login"])
        self._operator("identify", operator_id=a, pin="87654321")
        self.assertFalse(self._operator("state")["prompt_on_login"])
        self._operator("manage", action="enable", owner_pin="65432109")

        self.url_open("/web/session/logout", allow_redirects=False)
        login = html.fromstring(self.url_open("/web/login").text)
        token = login.xpath("//input[@name='csrf_token']/@value")[0]
        response = self.url_open("/web/login", data={
            "login": admin.login, "password": "shared-login-test-only", "csrf_token": token,
        }, allow_redirects=False)
        self.assertIn(response.status_code, (302, 303))
        self.csrf = re.search(r'csrf_token:\s*"([^"]+)"', self.url_open("/odoo").text).group(1)
        state = self._operator("state")
        self.assertTrue(state["prompt_on_login"])
        self.assertFalse(state["operator"])
        self.assertEqual({op["id"] for op in state["operators"]}, {a, b})
        self._operator("dismiss_prompt")
        self.assertIn("error", self._record("create", [[{"name": "Read-only session"}]]))
        identified = self._operator("identify", operator_id=b, pin="12345678")
        self.assertEqual(identified["operator"], "Operator B")
        self.assertFalse(identified["prompt_on_login"])
        self.url_open("/odoo")
        self.assertEqual(self._operator("state")["operator"], "Operator B")

    def test_11_login_picker_on_desktop_and_phone(self):
        self._configure()
        for size in ("1280x800", "390x844"):
            with self.subTest(viewport=size):
                if size == "390x844":
                    self._use(self._browser())
                    self._operator("manage", action="enable", owner_pin="65432109")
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

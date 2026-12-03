import secrets

from odoo import _, http
from odoo.exceptions import AccessError, ValidationError
from odoo.http import request

from ..models.activity import OperatorRequired
from ..models.identity import hash_pin, session_digest


class TrialComplete(Exception):
    """Roll back an installation check after all assertions passed."""


class OperatorController(http.Controller):
    def _account(self, owner=False):
        user = request.env["res.users"].browse(request.session.uid)
        if not user._is_internal() or (owner and not user.has_group("base.group_system")):
            raise AccessError(_("A Settings administrator is required for operator setup.") if owner
                              else _("An internal Odoo account is required."))
        return request.env["spx.audit.account"]._for_uid(user.id)

    def _csrf(self, csrf_token):
        if not isinstance(csrf_token, str) or not request.validate_csrf(csrf_token):
            raise AccessError(_("Refresh this page and try again."))

    def _event(self, operation, name, source="owner", operator=None):
        request.env["spx.audit.event"]._context_event(operation, name, source, operator)

    def _state(self):
        account = self._account()
        if not account:
            return {"configured": False, "enabled": False, "trial": False, "operator": False,
                    "operators": [], "prompt_on_login": False}
        binding = account._binding(request.session.sid)
        selected = binding.operator_id
        operators = account._operators()
        return {
            "configured": True, "enabled": account.enabled, "trial": bool(binding) and not account.enabled,
            "operator": selected.name if selected.active else False,
            "operators": [{"id": op.id, "name": op.name} for op in operators],
            "prompt_on_login": bool(operators and not selected.active and
                request.session.get("spx_operator_prompt_seen") != session_digest(request.session.sid)),
        }

    @http.route("/spx_operator/state", type="jsonrpc", auth="user", methods=["POST"], readonly=True)
    def state(self):
        return self._state()

    @http.route("/spx_operator/dismiss_prompt", type="jsonrpc", auth="user", methods=["POST"])
    def dismiss_prompt(self, csrf_token=None):
        self._csrf(csrf_token)
        self._account()
        # Only remember the display preference for this native login. It confers
        # no operator identity or permission to make a tracked change.
        request.session["spx_operator_prompt_seen"] = session_digest(request.session.sid)
        return True

    @http.route("/spx_operator/identify", type="jsonrpc", auth="user", methods=["POST"])
    def identify(self, operator_id, pin, csrf_token=None):
        self._csrf(csrf_token)
        account = self._account()
        if not account:
            raise ValidationError(_("Set up Operator Audit first."))
        operator = account._operators().filtered(lambda op: type(operator_id) is int and op.id == operator_id)
        binding = account._binding(request.session.sid)
        if binding.operator_id:
            self._event("lock", _("Switched operator"), "operator", binding.operator_id)
            account._bind(request.session.sid, request.env["spx.audit.operator"])
        if not operator or not operator._check_pin(pin):
            return {"error": _("PIN not accepted. After five failed attempts, wait ten minutes.")}
        account._bind(request.session.sid, operator)
        self._event("sign_in", _("Operator signed in"), "operator", operator)
        return self._state()

    @http.route("/spx_operator/lock", type="jsonrpc", auth="user", methods=["POST"])
    def lock(self, csrf_token=None, end_trial=False):
        self._csrf(csrf_token)
        account = self._account()
        if account:
            binding = account._binding(request.session.sid)
            if binding.operator_id:
                self._event("lock", _("Operator locked"), "operator", binding.operator_id)
            if end_trial and not account.enabled:
                binding._internal().unlink()
                account._forget_actor()
            else:
                account._bind(request.session.sid, request.env["spx.audit.operator"])
        return self._state()

    @http.route("/spx_operator/manage", type="jsonrpc", auth="user", methods=["POST"])
    def manage(self, action, owner_pin, csrf_token=None, name=None, new_pin=None, operator_id=None):
        self._csrf(csrf_token)
        account = self._account(owner=True)
        if action == "setup":
            if account:
                raise ValidationError(_("An owner PIN is already set for this account."))
            account = request.env["spx.audit.account"]._setup(request.session.uid, owner_pin)
            self._event("manage", _("Owner PIN set for this account"))
        elif not account or not account._check_pin(owner_pin):
            return {"error": _("Owner PIN not accepted. After five failed attempts, wait ten minutes.")}
        elif action == "add":
            operator = account._add_operator(name, new_pin)
            self._event("manage", _("Operator added: %s", operator.name))
        elif action in ("reset", "archive", "restore"):
            operator = account._operators(True).filtered(lambda op: type(operator_id) is int and op.id == operator_id)
            if not operator:
                raise ValidationError(_("Select an operator belonging to this account."))
            values = {"pin_hash": hash_pin(new_pin), "failures": 0, "retry_after": False} if action == "reset" else {"active": action == "restore"}
            operator._change(values)
            labels = {"reset": _("Operator PIN reset"), "archive": _("Operator deactivated"), "restore": _("Operator reactivated")}
            self._event("manage", "%s · %s" % (labels[action], operator.name))
        elif action in ("enable", "pause"):
            account._set_enabled(action == "enable")
            self._event("manage", _("PIN required for all sessions") if account.enabled else _("Account-wide PIN requirement paused"))
        elif action == "owner_pin":
            account._internal().write({"pin_hash": hash_pin(new_pin), "failures": 0, "retry_after": False})
            self._event("manage", _("Owner PIN changed"))
        elif action != "list":
            raise ValidationError(_("Unknown operator action."))
        return {
            **self._state(),
            "staff": [{"id": op.id, "name": op.name, "active": op.active} for op in account._operators(True)],
        }

    @http.route("/spx_operator/check", type="jsonrpc", auth="user", methods=["POST"])
    def check_installation(self, csrf_token=None):
        self._csrf(csrf_token)
        if self._account(owner=True):
            raise ValidationError(_("This installation check is available before setting the owner PIN."))
        env = request.env
        accounts = env["spx.audit.account"]
        uid, sid = request.session.uid, request.session.sid
        tag_model = env["res.partner.category"].with_context(tracking_disable=True)
        event_model = env["spx.audit.event"].sudo()
        # Isolate the check in one transaction. Contact tags trigger real ORM hooks
        # without creating customers, messages, stock or accounting documents.
        def require(condition):
            if not condition:
                raise ValidationError(_("The operator installation check did not pass."))

        try:
            with env.cr.savepoint():
                owner, first_pin, second_pin = [str(10000000 + secrets.randbelow(90000000)) for _ in range(3)]
                profile = accounts._setup(uid, owner)
                first = profile._add_operator("Audit check A", first_pin)
                second = profile._add_operator("Audit check B", second_pin)
                profile._set_enabled(True)
                try:
                    tag_model.create({"name": "Operator Audit installation check"})
                except OperatorRequired:
                    pass
                else:
                    require(False)
                require(not first._check_pin("invalid") and first._check_pin(first_pin))
                profile._bind(sid, first)
                tag = tag_model.create({"name": "Operator Audit installation check"})
                require(second._check_pin(second_pin))
                profile._bind(sid, second)
                tag.write({"name": "Operator Audit switch check"})
                require(tag.create_uid.id == uid and tag.write_uid.id == uid)
                domain = [("model_name", "=", tag._name), ("record_id", "=", tag.id), ("user_id", "=", uid)]
                require(event_model.search_count(domain + [("operator_name", "=", first.name), ("operation", "=", "create")]) == 1)
                require(event_model.search_count(domain + [("operator_name", "=", second.name), ("operation", "=", "write")]) == 1)
                setting = env["ir.config_parameter"].create({
                    "key": "spx_operator_audit.check." + secrets.token_hex(12), "value": "temporary check value",
                })
                setting_event = event_model.search([
                    ("model_name", "=", setting._name), ("record_id", "=", setting.id),
                    ("source", "=", "operator"), ("operation", "=", "create"),
                ])
                require(len(setting_event) == 1 and setting_event.operator_name == second.name)
                require("temporary check value" not in setting_event.record_name)
                require(not profile._binding(secrets.token_urlsafe(64)))
                raise TrialComplete()
        except TrialComplete:
            pass
        finally:
            accounts._forget_actor()
        return {"passed": True}

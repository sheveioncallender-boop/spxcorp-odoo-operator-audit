from ipaddress import ip_address

from odoo import _, api, fields, models
from odoo.exceptions import UserError
from odoo.http import request

from .identity import login_requires_operator


# Login and transport bookkeeping are produced by simply opening a session.
# All other persistent ORM models are eligible, including models added later.
BOOKKEEPING = frozenset("""
    bus.bus bus.presence res.users.log res.device.log ir.logging ir.cron.progress
    ir.cron.trigger mail.guest mail.link.preview discuss.channel.rtc.session
""".split())
BACKGROUND_INTERNAL = frozenset("""
    ir.cron ir.attachment ir.asset ir.model.data ir.model.fields.selection
    mail.notification mail.mail discuss.channel.member
""".split())
PRIVATE_LABELS = ("ir.", "auth.", "auth_", "iap.", "mail.", "res.users.", "payment.", "documents.")
SECRET_MODEL_WORDS = ("credential", "password", "secret", "apikey", "token", "vault")
SOURCE = [
    ("operator", "Staff operator"), ("owner", "Owner administration"),
    ("woocommerce", "WooCommerce integration"), ("background", "Background / server"),
    ("api", "External API"), ("pos", "Point of Sale"), ("website", "Website / portal"),
    ("service", "Other HTTP service"),
]
EVENT = [
    ("create", "Created"), ("write", "Updated"), ("unlink", "Deleted"),
    ("validate", "Validated transfer"), ("post", "Posted"), ("confirm", "Confirmed"),
    ("archive", "Archived"), ("restore", "Unarchived"), ("sign_in", "Operator signed in"),
    ("lock", "Operator locked"), ("manage", "Operator administration"), ("button", "Ran action"),
]
POS_SYNC = {
    ("pos.order", "sync_from_ui"), ("pos.order", "remove_from_ui"), ("pos.config", "open_ui"),
    ("pos.config", "open_existing_session_cb"), ("pos.session", "try_cash_in_out"),
    ("pos.session", "delete_cash_in_out"), ("pos.session", "delete_opening_control_session"),
    ("pos.session", "close_session_from_ui"), ("pos.session", "set_opening_control"),
    ("pos.session", "post_closing_cash_details"), ("pos.session", "update_closing_control_state_session"),
    ("pos.session", "action_pos_session_open"),
}


class OperatorRequired(UserError):
    """An enrolled browser must identify the operator before a covered change."""


class Activity(models.Model):
    _name = "spx.audit.event"
    _inherit = "spx.audit.protected"
    _description = "Operator activity"
    _order = "id desc"
    _rec_name = "record_name"

    occurred_at = fields.Datetime(required=True, default=fields.Datetime.now, index=True)
    source = fields.Selection(SOURCE, required=True, index=True)
    operation = fields.Selection(EVENT, required=True, index=True)
    operator_name = fields.Char(index=True)
    ip_address = fields.Char(string="IP Address", readonly=True, copy=False, prefetch=False,
                             index="btree_not_null",
                             help="Connection address received by Odoo when this staff activity occurred.")
    user_id = fields.Many2one("res.users", string="Odoo account", ondelete="set null", index=True)
    company_id = fields.Many2one("res.company", ondelete="set null", index=True)
    model_name = fields.Char(string="Model", index=True)
    record_id = fields.Integer(string="Record ID", index=True)
    record_name = fields.Char(string="Record", required=True)
    changed_fields = fields.Char(string="Fields submitted")
    state_before = fields.Char(string="Previous state")
    state_after = fields.Char(string="New state")
    method_name = fields.Char(string="Action method")
    pos_cashier = fields.Char(string="Native POS cashier")

    @api.model_create_multi
    def create(self, vals_list):
        # Old views and writers must keep working between a code rollout and
        # the database upgrade that adds this optional column.
        if request and request.db == self.env.cr.dbname and self.env["ir.model.fields"]._get(self._name, "ip_address"):
            address = connection_ip(request.httprequest.remote_addr)
            if address:
                staff_sources = {"owner", "operator"}
                if (any(vals.get("source") == "pos" for vals in vals_list) and request.session.uid
                        and request.httprequest.path.startswith(("/pos/", "/web/dataset/"))
                        and request.env.user._is_internal()):
                    staff_sources.add("pos")
                vals_list = [dict(vals, ip_address=address) if vals.get("source") in staff_sources else vals
                             for vals in vals_list]
        return super().create(vals_list)

    def _context_event(self, operation, name, source, operator=None):
        self._internal().create({
            "operation": operation, "record_name": name, "source": source,
            "user_id": self.env.uid, "company_id": self.env.company.id,
            "operator_name": operator.name if operator else False,
        })


def connection_ip(remote_addr):
    # Odoo has already applied its configured reverse proxy policy to this
    # address. Only a validated IP literal belongs in an activity entry.
    try:
        return str(ip_address(remote_addr)).partition("%")[0]
    except ValueError:
        return False


def request_source(req):
    path = req.httprequest.path
    if path.startswith("/immortelle_bridge/v1/") and path.endswith("/order"):
        return "woocommerce"
    if path.startswith(("/xmlrpc", "/jsonrpc", "/json/2/")):
        return "api"
    if path.startswith(("/shop", "/my/", "/payment/", "/website/form/")):
        return "website"
    if path.startswith(("/pos/", "/pos-self/", "/pos-self-order/")):
        return "pos"
    if getattr(req.httprequest, "method", "POST") in ("GET", "HEAD", "OPTIONS"):
        return "ignore"
    if path.startswith(("/web/assets/", "/web/webclient/", "/mail/rtc/", "/mail/data",
                        "/mail/thread/data", "/mail/thread/messages", "/mail/init_messaging",
                        "/web/login", "/web/session/", "/web/signup", "/web/reset_password",
                        "/auth_", "/websocket", "/longpolling/", "/bus/")):
        return "ignore"
    if path.startswith("/web/dataset/"):
        params = req.get_json_data().get("params", {})
        if (params.get("model"), params.get("method")) in POS_SYNC:
            return "pos"
    return "browser" if req.session.uid else "service"


class AuditBase(models.AbstractModel):
    _inherit = "base"

    def _spx_actor(self, *, require=True, for_button=False):
        if (not self.env.registry.ready or self._name.startswith("spx.audit.") or
                self._name in BOOKKEEPING or (self._transient and not for_button) or
                (not self._auto and not for_button)):
            return None
        accounts = self.env["spx.audit.account"]
        profiles = accounts._profiles()
        if not profiles:
            return None
        active = any(enabled for _, enabled in profiles.values())
        if not request:
            return ("background", False, self.env.uid) if active and self._name not in BACKGROUND_INTERNAL else None

        source = request_source(request)
        if getattr(request, "db", None) != self.env.cr.dbname and source != "api":
            return ("background", False, self.env.uid) if active and self._name not in BACKGROUND_INTERNAL else None
        if source == "ignore":
            return None
        if source != "browser":
            return (source, False, self.env.uid) if active and self._name not in BACKGROUND_INTERNAL else None
        uid = request.session.uid
        if uid not in profiles:
            return None
        profile_id, enabled = profiles[uid]
        # One binding lookup for the transaction, including dependent writes done
        # under sudo. The authenticated HTTP session identifies the initiator.
        key = ("spx_operator_audit", profile_id, request.session.sid)
        if key not in self.env.cr.cache:
            account = accounts.sudo().browse(profile_id)
            binding = account._binding(request.session.sid)
            operator = binding.operator_id
            self.env.cr.cache[key] = (bool(binding), operator.name if operator.active else False,
                                      account._in_recovery(request.session))
        trial, name, recovery = self.env.cr.cache[key]
        if recovery and not name:
            return ("owner", "Owner recovery", uid)
        if not enabled and not trial and not login_requires_operator(request.session):
            return None
        if not name and not require:
            return None
        if not name:
            raise OperatorRequired(_("Choose Staff Operator in the top bar and enter your PIN, then repeat the change."))
        return ("operator", name, uid)

    def _spx_label(self):
        fallback = f"{self._description or self._name} #{self.id}"
        if self._transient or self._name.startswith(PRIVATE_LABELS) or any(word in self._name for word in SECRET_MODEL_WORDS):
            return fallback
        # Never evaluate an arbitrary display-name computation to make an audit
        # row. Prefer a conventional stored record name on standard and custom apps.
        name_field = self._rec_name
        field = self._fields.get(name_field)
        if name_field in ("name", "x_name", "reference", "number") and field and field.type == "char" and field.store and not field.groups:
            return self[name_field] or fallback
        return fallback

    def _spx_snapshot(self):
        rows = []
        company = self._fields.get("company_id")
        state = self._fields.get("state")
        for rec in self.sudo():
            if isinstance(rec.id, int):
                company_id = rec.company_id.id if company and company.type == "many2one" and company.comodel_name == "res.company" else False
                rows.append((rec, rec._spx_label(), company_id or self.env.company.id,
                             rec.state if state and state.type == "selection" else False))
        return rows

    def _spx_log(self, actor, operation, rows, values=None, previous=None):
        events = []
        for i, (rec, label, company_id, state) in enumerate(rows):
            submitted = values[i] if isinstance(values, list) else values or {}
            before, had_completion, was_active = (previous or {}).get(rec.id, (False, False, None))
            verb = operation
            if operation == "write":
                if rec._name == "stock.picking" and "date_done" in submitted and not had_completion and rec.date_done and state == "done":
                    verb = "validate"
                elif rec._name == "account.move" and before != state and state == "posted":
                    verb = "post"
                elif rec._name in ("sale.order", "purchase.order") and before != state and state in ("sale", "purchase"):
                    verb = "confirm"
                elif "active" in submitted and was_active is not None and was_active != rec.active:
                    verb = "restore" if rec.active else "archive"
            events.append({
                "source": actor[0], "operator_name": actor[1], "user_id": actor[2], "operation": verb,
                "model_name": rec._name, "record_id": rec.id, "record_name": label[:256],
                "company_id": company_id, "changed_fields": ", ".join(sorted(submitted)),
                "state_before": state if operation == "unlink" else (before if before != state else False),
                "state_after": state if operation != "unlink" and before != state else False,
                "pos_cashier": rec.employee_id.name if operation != "unlink" and rec._name == "pos.order"
                              and "employee_id" in rec._fields and rec.employee_id else False,
            })
        if events:
            self.env["spx.audit.event"]._internal().create(events)

    @api.model_create_multi
    def create(self, vals_list):
        actor = self._spx_actor()
        records = super().create(vals_list)
        if actor:
            records._spx_log(actor, "create", records._spx_snapshot(), vals_list)
        return records

    def write(self, vals):
        actor = self._spx_actor() if self and vals and any(isinstance(i, int) for i in self._ids) else None
        previous = {}
        if actor:
            previous = {
                rec.id: (
                    rec.state if "state" in rec._fields and rec._fields["state"].type == "selection" else False,
                    bool(rec.date_done) if rec._name == "stock.picking" and "date_done" in vals else False,
                    rec.active if "active" in vals and getattr(rec._fields.get("active"), "type", "") == "boolean" else None,
                ) for rec in self.sudo() if isinstance(rec.id, int)
            }
        result = super().write(vals)
        if actor:
            self._spx_log(actor, "write", self._spx_snapshot(), vals, previous)
        return result

    def unlink(self):
        actor = self._spx_actor() if self else None
        rows = self._spx_snapshot() if actor else []
        result = super().unlink()
        if actor:
            self._spx_log(actor, "unlink", rows)
        return result

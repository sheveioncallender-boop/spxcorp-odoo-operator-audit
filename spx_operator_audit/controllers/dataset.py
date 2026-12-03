from odoo import http
from odoo.addons.web.controllers.dataset import DataSet
from odoo.http import request


class AuditDataSet(DataSet):
    @http.route()
    def call_button(self, model, method, args, kwargs, path=None):
        records = request.env[model]
        # Opening a form or wizard can use an object button. Demand identity on
        # actual persisted changes, and before applying a Settings wizard.
        actor = records._spx_actor(require=model == "res.config.settings" and method == "execute", for_button=True)
        # Odoo detaches the HTTP request while it upgrades its registry. Mark
        # the start of IP logging once normal request handling resumes.
        enabling_ip_log = (model == "ir.module.module" and method == "button_immediate_upgrade"
                           and not request.env["ir.model.fields"]._get("spx.audit.event", "ip_address"))
        result = super().call_button(model, method, args, kwargs, path=path)
        if enabling_ip_log and request.env["ir.model.fields"]._get("spx.audit.event", "ip_address"):
            account = request.env["spx.audit.account"]._for_uid(request.session.uid)
            if account:
                operator = account._binding(request.session.sid).operator_id
                request.env["spx.audit.event"]._context_event(
                    "manage", request.env._("IP address logging enabled"), "owner", operator)
        if actor and actor[0] == "operator" and not request.env.cr.readonly:
            ids = args[0] if args else []
            ids = [ids] if type(ids) is int else ids
            ids = [i for i in ids if type(i) is int] if isinstance(ids, (list, tuple)) else []
            events = [{
                "source": actor[0], "operator_name": actor[1], "user_id": actor[2],
                "company_id": request.env.company.id, "operation": "button", "model_name": model,
                "record_id": rid, "record_name": f"{records._description} #{rid}" if rid else records._description,
                "method_name": method,
            } for rid in dict.fromkeys(ids or [0])]
            request.env["spx.audit.event"]._internal().create(events)
        return result

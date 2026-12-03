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
        result = super().call_button(model, method, args, kwargs, path=path)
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

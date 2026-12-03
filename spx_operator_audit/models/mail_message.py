from collections import defaultdict

from odoo import api, fields, models
from odoo.addons.mail.tools.discuss import Store


class MailMessage(models.Model):
    _inherit = "mail.message"

    spx_operator_name = fields.Char(
        string="Staff operator", compute="_compute_spx_operator_name", groups="base.group_user",
    )

    @api.depends("model", "res_id", "message_type", "author_id", "author_guest_id")
    def _compute_spx_operator_name(self):
        documents = self.filtered(lambda message: (
            message.model and message.model != "discuss.channel" and message.res_id
            and message.message_type in ("comment", "notification")
            and message.author_id and not message.author_guest_id
        ))
        names = defaultdict(set)
        if documents:
            # The caller already has access to these messages. Read only their exact
            # creation events, including those produced by earlier module versions.
            events = self.env["spx.audit.event"].sudo().search_fetch([
                ("model_name", "=", "mail.message"), ("record_id", "in", documents.ids),
                ("source", "in", ["operator", "owner"]), ("operation", "=", "create"),
                ("operator_name", "!=", False), ("user_id", "!=", False),
            ], ["record_id", "user_id", "operator_name"])
            for event in events:
                names[event.record_id, event.user_id.partner_id.id].add(event.operator_name)

        for message in self:
            candidates = names.get((message.id, message.author_id.id))
            message.spx_operator_name = next(iter(candidates)) if candidates and len(candidates) == 1 else False

    def _to_store_defaults(self, target):
        result = super()._to_store_defaults(target)
        if target.is_internal(self.env):
            # A notification can be prepared on behalf of an external sender. The
            # known internal recipient may see the alias on an accessible message.
            result.append(Store.Attr("spx_operator_name", sudo=True))
        return result

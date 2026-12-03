from datetime import timedelta
import hashlib
import re
import secrets

from passlib.hash import pbkdf2_sha512

from odoo import _, api, fields, models
from odoo.exceptions import AccessError, ValidationError
from odoo.http import STORED_SESSION_BYTES, request
from odoo.tools import SQL


_PIN = re.compile(r"[0-9]{6,12}\Z")
_HASHER = pbkdf2_sha512.using(rounds=210000)
_INTERNAL = object()


def hash_pin(value):
    if not isinstance(value, str) or not _PIN.fullmatch(value):
        raise ValidationError(_("Enter a PIN of 6 to 12 digits."))
    return _HASHER.hash(value)


def session_digest(sid):
    # Odoo keeps this part across soft rotation and replaces it on logout/login.
    return hashlib.sha256(sid[:STORED_SESSION_BYTES].encode()).hexdigest()


def login_requires_operator(session):
    return session.get("spx_operator_login") == session_digest(session.sid)


def valid_master_password(value):
    return isinstance(value, str) and 15 <= len(value) <= 128 and bool(value.strip())


class Protected(models.AbstractModel):
    _name = "spx.audit.protected"
    _description = "Private operator audit data"

    def _internal(self):
        return self.sudo().with_context({"_spx_audit_internal": _INTERNAL})

    def _check_internal(self):
        if self.env.context.get("_spx_audit_internal") is not _INTERNAL:
            raise AccessError(_("Use Operator Audit to manage these records."))

    @api.model_create_multi
    def create(self, vals_list):
        self._check_internal()
        return super().create(vals_list)

    def write(self, vals):
        self._check_internal()
        return super().write(vals)

    @api.ondelete(at_uninstall=False)
    def _unlink_only_internally(self):
        self._check_internal()


class Credential(models.AbstractModel):
    _name = "spx.audit.credential"
    _inherit = "spx.audit.protected"
    _description = "Private PIN verification"

    pin_hash = fields.Char(required=True, copy=False, groups="base.group_no_one")
    failures = fields.Integer(default=0)
    retry_after = fields.Datetime()

    def _check_pin(self, pin):
        return self._check_secret(pin, lambda value: isinstance(value, str) and _PIN.fullmatch(value))

    def _check_secret(self, value, validate):
        self.ensure_one()
        # Serialize attempts across workers. Returning a rejection lets the HTTP
        # transaction commit the failure counter even when the PIN was wrong.
        self.env.cr.execute(SQL("SELECT id FROM %s WHERE id = %s FOR UPDATE",
                                SQL.identifier(self._table), self.id))
        self.invalidate_recordset(["pin_hash", "failures", "retry_after"])
        now = fields.Datetime.now()
        if self.retry_after and self.retry_after > now:
            return False
        if validate(value) and _HASHER.verify(value, self.pin_hash):
            if self.failures or self.retry_after:
                self._internal().write({"failures": 0, "retry_after": False})
            return True
        failures = (0 if self.retry_after else self.failures) + 1
        self._internal().write({
            "failures": failures,
            "retry_after": now + timedelta(minutes=10) if failures >= 5 else False,
        })
        return False


class Account(models.Model):
    _name = "spx.audit.account"
    _inherit = "spx.audit.credential"
    _description = "Shared Odoo account for operator attribution"
    _rec_name = "user_id"

    user_id = fields.Many2one("res.users", required=True, ondelete="cascade")
    enabled = fields.Boolean()
    _unique_user = models.Constraint("UNIQUE(user_id)", "This account is already configured.")

    def _profiles(self):
        key = "spx_operator_audit_profiles"
        if key not in self.env.cr.cache:
            self.env.cr.cache[key] = {rec.user_id.id: (rec.id, rec.enabled) for rec in self.sudo().search([])}
        return self.env.cr.cache[key]

    def _forget_actor(self):
        cache = self.env.cr.cache
        for key in list(cache):
            if key == "spx_operator_audit_profiles" or (isinstance(key, tuple) and key[:1] == ("spx_operator_audit",)):
                cache.pop(key, None)

    def _for_uid(self, uid):
        info = self._profiles().get(uid)
        return self.sudo().browse(info[0] if info else [])

    def _setup(self, uid, owner_pin):
        profile = self._internal().create({"user_id": uid, "pin_hash": hash_pin(owner_pin)})
        self._forget_actor()
        return profile

    def _set_enabled(self, enabled):
        self.ensure_one()
        if enabled and not self.env["spx.audit.operator"].sudo().search_count([
            ("account_id", "=", self.id), ("active", "=", True),
        ]):
            raise ValidationError(_("Add an active operator first."))
        self._internal().write({"enabled": enabled})
        if not enabled:
            self.env["spx.audit.binding"]._internal().search([
                ("account_id", "=", self.id), ("operator_id", "=", False),
            ]).unlink()
        self._forget_actor()

    def _operators(self, include_archived=False):
        return self.env["spx.audit.operator"].sudo().with_context(active_test=not include_archived).search(
            [("account_id", "=", self.id)], order="name, id"
        )

    def _binding(self, sid):
        return self.env["spx.audit.binding"].sudo().search([
            ("account_id", "=", self.id), ("session_digest", "=", session_digest(sid)),
        ], limit=1)

    def _bind(self, sid, operator):
        self._forget_actor()
        # Two simultaneous tabs can choose a staff member on the same session.
        # The database keeps exactly one binding and Odoo retries serialization conflicts.
        bindings = self.env["spx.audit.binding"].sudo()
        bindings.flush_model()
        self.env.cr.execute("""
            INSERT INTO spx_audit_binding
                (account_id, session_digest, operator_id, create_uid, write_uid, create_date, write_date)
            VALUES (%s, %s, %s, %s, %s, NOW() AT TIME ZONE 'UTC', NOW() AT TIME ZONE 'UTC')
            ON CONFLICT (account_id, session_digest) DO UPDATE SET
                operator_id = EXCLUDED.operator_id, write_uid = EXCLUDED.write_uid, write_date = EXCLUDED.write_date
            RETURNING id
        """, (self.id, session_digest(sid), operator.id or None, self.env.uid, self.env.uid))
        bindings.browse(self.env.cr.fetchone()[0]).invalidate_recordset()

    def _add_operator(self, name, pin):
        name = name.strip() if isinstance(name, str) else ""
        if not name or len(name) > 100:
            raise ValidationError(_("Enter a name of 1 to 100 characters."))
        if name.casefold() == "owner recovery":
            raise ValidationError(_("Choose a staff name. Owner recovery is reserved for the account owner."))
        if self._operators(True).filtered(lambda op: op.name.casefold() == name.casefold()):
            raise ValidationError(_("An operator with this name already exists."))
        return self.env["spx.audit.operator"]._internal().create({
            "account_id": self.id, "name": name, "pin_hash": hash_pin(pin),
        })

    def _master(self):
        self.ensure_one()
        recovery = self.env["spx.audit.recovery"].sudo()
        # An already-installed system can briefly serve the new code before the
        # module upgrade creates this model. Existing operator sessions still work.
        if not self.env["ir.model"]._get_id(recovery._name):
            return recovery
        return recovery.search([("account_id", "=", self.id)], limit=1)

    def _in_recovery(self, session):
        claim = session.get("spx_operator_recovery")
        if not isinstance(claim, list) or len(claim) != 3 or claim[:2] != [self.id, session_digest(session.sid)]:
            return False
        master = self._master()
        return bool(master and master.generation == claim[2])

    def _start_recovery(self, session, master):
        self._bind(session.sid, self.env["spx.audit.operator"])
        session["spx_operator_recovery"] = [self.id, session_digest(session.sid), master.generation]


class Recovery(models.Model):
    _name = "spx.audit.recovery"
    _inherit = "spx.audit.credential"
    _description = "Private operator recovery credential"
    _rec_name = "account_id"

    account_id = fields.Many2one("spx.audit.account", required=True, ondelete="cascade", index=True)
    generation = fields.Char(required=True, copy=False, groups="base.group_no_one")
    _unique_account = models.Constraint("UNIQUE(account_id)", "This account already has a master password.")

    def _set_password(self, account, password):
        if not valid_master_password(password):
            raise ValidationError(_("Use a master password of 15 to 128 characters."))
        values = {"pin_hash": _HASHER.hash(password), "generation": secrets.token_urlsafe(24),
                  "failures": 0, "retry_after": False}
        if self:
            self._internal().write(values)
            return self
        return self._internal().create({"account_id": account.id, **values})


class Operator(models.Model):
    _name = "spx.audit.operator"
    _inherit = "spx.audit.credential"
    _description = "Named staff operator"

    name = fields.Char(required=True)
    active = fields.Boolean(default=True)
    account_id = fields.Many2one("spx.audit.account", required=True, ondelete="cascade", index=True)
    _unique_name = models.Constraint("UNIQUE(account_id, name)", "Choose a distinct operator name.")

    def _change(self, values):
        self.ensure_one()
        if values.get("active") is False and self.account_id.enabled and not (self.account_id._operators() - self):
            raise ValidationError(_("Keep an active operator or pause enforcement first."))
        self._internal().write(values)
        # Preserve trial sessions as locked sessions when a credential is revoked.
        self.env["spx.audit.binding"].sudo().search([("operator_id", "=", self.id)])._internal().write(
            {"operator_id": False}
        )


class Binding(models.Model):
    _name = "spx.audit.binding"
    _inherit = "spx.audit.protected"
    _description = "Operator selected in one Odoo browser session"
    _rec_name = "account_id"

    account_id = fields.Many2one("spx.audit.account", required=True, ondelete="cascade", index=True)
    session_digest = fields.Char(required=True, index=True)
    operator_id = fields.Many2one("spx.audit.operator", ondelete="set null")
    _unique_session = models.Constraint("UNIQUE(account_id, session_digest)", "Session already registered.")

    @api.autovacuum
    def _gc_expired_bindings(self):
        # Stale bindings may safely expire. The next write asks for a PIN again.
        self._internal().search([("write_date", "<", fields.Datetime.now() - timedelta(days=90))]).unlink()


class IrHttp(models.AbstractModel):
    _inherit = "ir.http"

    def session_info(self):
        result = super().session_info()
        result["spx_operator_configured"] = self.env.uid in self.env["spx.audit.account"]._profiles()
        return result


class Users(models.Model):
    _inherit = "res.users"

    def authenticate(self, credential, user_agent_env):
        result = super().authenticate(credential, user_agent_env)
        if (request and user_agent_env and user_agent_env.get("interactive") and
                request.httprequest.path in ("/web/login", "/web/session/authenticate")):
            account = self.env["spx.audit.account"]._for_uid(result["uid"])
            if account:
                request.session["spx_operator_new_login"] = result["uid"]
        return result

    def _on_webclient_bootstrap(self):
        result = super()._on_webclient_bootstrap()
        if request and request.session.get("spx_operator_new_login") == self.id:
            # Native authentication (including MFA) and hard session rotation have
            # finished. Only a back-office page activates the sign-in requirement.
            request.session["spx_operator_login"] = session_digest(request.session.sid)
            request.session.pop("spx_operator_new_login", None)
        return result

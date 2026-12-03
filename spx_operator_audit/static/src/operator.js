/** @odoo-module **/

import { Component, onWillStart, reactive, useRef, useState } from "@odoo/owl";
import { Dialog } from "@web/core/dialog/dialog";
import { _t } from "@web/core/l10n/translation";
import { rpc } from "@web/core/network/rpc";
import { registry } from "@web/core/registry";
import { useService } from "@web/core/utils/hooks";
import { session } from "@web/session";

function mutate(path, values = {}) {
    return rpc("/spx_operator/" + path, { ...values, csrf_token: odoo.csrf_token });
}

function errorMessage(error) {
    return error.data?.message || error.message || _t("The request could not be completed.");
}

class IdentifyDialog extends Component {
    static template = "spx_operator_audit.Identify";
    static components = { Dialog };
    static props = { close: Function, audit: Object, reason: String };

    setup() {
        this.data = useState({ selected: "", pin: "", error: "", busy: false });
        this.status = useState(this.props.audit.status);
        this.pinInput = useRef("pin");
    }

    focusPin() {
        this.pinInput.el?.focus();
    }

    async identify() {
        if (this.data.busy) {
            return;
        }
        this.data.busy = true;
        this.data.error = "";
        try {
            const result = await mutate("identify", { operator_id: Number(this.data.selected), pin: this.data.pin });
            this.data.pin = "";
            if (result.error) {
                this.data.error = result.error;
                this.focusPin();
                return;
            }
            this.props.audit.update(result);
        } catch (error) {
            this.data.error = errorMessage(error);
        } finally {
            this.data.busy = false;
        }
    }
}

const auditService = {
    dependencies: ["dialog", "notification"],
    start(env, { dialog, notification }) {
        const status = reactive({ configured: !!session.spx_operator_configured, operator: false, operators: [], trial: false, enabled: false });
        const channel = typeof BroadcastChannel === "function" ? new BroadcastChannel("spx_operator_" + session.db + "_" + session.uid) : null;
        let switching = false;
        let closePicker = null;
        let pickerReason = null;
        let checkLogin = false;
        let version = 0;

        function showPicker(reason) {
            if (closePicker) {
                return;
            }
            pickerReason = reason;
            closePicker = dialog.add(IdentifyDialog, { audit, reason }, {
                onClose: () => {
                    closePicker = null;
                    pickerReason = null;
                    if (reason === "login" && !status.operator && status.prompt_on_login) {
                        status.prompt_on_login = false;
                        mutate("dismiss_prompt").then(() => channel?.postMessage("changed")).catch(() => {});
                    }
                },
            });
        }

        function applyState(result) {
            Object.assign(status, result);
            if (closePicker && (status.operator || (pickerReason === "login" && !status.prompt_on_login))) {
                closePicker();
            }
            if (checkLogin) {
                checkLogin = false;
                if (status.prompt_on_login && !switching) {
                    showPicker("login");
                }
            }
        }

        const audit = {
            status,
            update(result) {
                version++;
                applyState(result);
                channel?.postMessage("changed");
            },
            async refresh() {
                const current = ++version;
                const result = await rpc("/spx_operator/state");
                if (current === version) {
                    applyState(result);
                }
            },
            async choose(retry = false) {
                if (closePicker || switching) {
                    return;
                }
                switching = true;
                try {
                    await audit.refresh();
                    if (!status.operators.length || (retry && status.operator)) {
                        return;
                    }
                    if (status.operator) {
                        audit.update(await mutate("lock"));
                    }
                    showPicker(retry ? "retry" : "switch");
                } catch (error) {
                    notification.add(errorMessage(error), { type: "danger" });
                } finally {
                    switching = false;
                }
            },
        };
        const reload = () => audit.refresh().catch(() => {});
        channel?.addEventListener("message", reload);
        window.addEventListener("focus", () => {
            if (status.configured) {
                reload();
            }
        });
        env.bus.addEventListener("WEB_CLIENT_READY", () => {
            if (status.configured) {
                checkLogin = true;
                reload();
            }
        }, { once: true });
        return audit;
    },
};
registry.category("services").add("spx_operator_audit", auditService);

class OperatorBadge extends Component {
    static template = "spx_operator_audit.Badge";
    static props = {};
    setup() {
        this.audit = useService("spx_operator_audit");
        this.status = useState(this.audit.status);
    }
}
registry.category("systray").add("spx_operator_audit.switch", { Component: OperatorBadge }, { sequence: 40 });

registry.category("error_handlers").add("spx_operator_audit.required", (env, error, original) => {
    if (original.exceptionName === "odoo.addons.spx_operator_audit.models.activity.OperatorRequired") {
        error.unhandledRejectionEvent?.preventDefault();
        env.services.spx_operator_audit.choose(true);
        return true;
    }
}, { sequence: 55 });

class StaffSetup extends Component {
    static template = "spx_operator_audit.Setup";
    static props = ["*"];
    setup() {
        this.audit = useService("spx_operator_audit");
        this.status = useState(this.audit.status);
        this.data = useState({ owner: "", confirm: "", pin: "", name: "", selected: "", action: "add", staff: [], busy: false, error: "", notice: "" });
        onWillStart(() => this.audit.refresh());
    }

    async run(action) {
        if (this.data.busy) {
            return;
        }
        this.data.error = "";
        this.data.notice = "";
        this.data.busy = true;
        try {
            if (action === "setup" && this.data.owner !== this.data.confirm) {
                this.data.error = _t("The two owner PINs must match.");
                return;
            }
            if (action === "check") {
                const result = await mutate("check");
                if (result.passed) {
                    this.data.notice = _t("Installation check passed. A missing PIN blocked the first change, two operators recorded separate changes in Contacts and Settings, and Odoo retained the shared account. Test records were rolled back.");
                }
                return;
            }
            if (action === "end_trial") {
                this.audit.update(await mutate("lock", { end_trial: true }));
                this.data.notice = _t("This browser has left the trial.");
                return;
            }
            const result = await mutate("manage", { action, owner_pin: this.data.owner, new_pin: this.data.pin,
                name: this.data.name, operator_id: Number(this.data.selected) });
            if (result.error) {
                this.data.error = result.error;
                return;
            }
            this.audit.update(result);
            this.data.staff = result.staff;
            if (action === "enable" || action === "pause") {
                this.data.action = "add";
            }
            this.data.selected = "";
            this.data.name = "";
            this.data.notice = action === "list" ? _t("Operator list refreshed.") : _t("Saved.");
        } catch (error) {
            this.data.error = errorMessage(error);
        } finally {
            this.data.owner = "";
            this.data.confirm = "";
            this.data.pin = "";
            this.data.busy = false;
        }
    }
}
registry.category("actions").add("spx_operator_audit.setup", StaffSetup);

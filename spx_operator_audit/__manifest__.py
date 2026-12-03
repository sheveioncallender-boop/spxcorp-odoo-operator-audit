{
    "name": "Spxcorp Operator Audit",
    "version": "19.0.1.3.0",
    "summary": "Identify staff working through a shared Odoo account",
    "author": "Spxcorp Limited",
    "license": "LGPL-3",
    "category": "Administration",
    "depends": ["web", "mail"],
    "data": ["security/ir.model.access.csv", "views/operator_audit.xml"],
    "assets": {
        "web.assets_backend": [
            "spx_operator_audit/static/src/operator.js",
            "spx_operator_audit/static/src/operator.xml",
            "spx_operator_audit/static/src/chatter.xml",
        ],
    },
    "application": True,
    "installable": True,
}

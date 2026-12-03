# Spxcorp Operator Audit for Odoo 19

Identify the person working through a shared internal Odoo account. Staff use the normal Odoo login. A personal PIN identifies the operator inside that browser session. The add-on records the operator alongside the existing Odoo account.

## Set up the shared account

1. Add this repository to the instance's add-ons path. Update the Apps list and activate **Spxcorp Operator Audit**. The technical name is `spx_operator_audit`. It depends on the standard Web module.
2. Sign in to the shared account with Settings access and open **Operator Audit → Staff Operators**. Before setting the owner PIN, **Run installation check** verifies two temporary identities against real Odoo contact tags in a transaction that rolls back.
3. Set a private **owner PIN** of 6 to 12 digits. The first Settings administrator to perform setup for this Odoo account establishes its owner PIN. Keep it in the owner's password manager.
4. Choose **Add operator**, enter the person's name, assign a personal PIN and authorize the change with the owner PIN. Repeat for each person.
5. To test on one browser, select **Choose operator**. Other sessions continue as usual. **End browser trial** releases that test session.
6. Once staff have their PINs, choose **Require PIN for this Odoo account** and enter the owner PIN. Existing and new browser sessions must identify an operator before their next tracked change. Staff can browse without selecting a name.

## During a shift

The top bar displays the active operator. Select it to hand over a shared device. Opening the switch locks the previous identity immediately. After signing in, retry a change that prompted for a PIN. Browser tabs sharing the same Odoo session share one operator. Different browsers and devices can work simultaneously under different names. Logging out of Odoo ends the association with that browser login.

**Operator Audit → Activity Log** shows the time, operator, Odoo account, action and record. Open an entry for the record ID, submitted field names and relevant workflow state. Filter by staff actions or automated activity. Native Created by and Last Updated by continue to identify the Odoo account.

## What gets recorded

| Area | Covered activity |
| --- | --- |
| Sales and purchasing | Orders and lines, including confirmations |
| Warehouse and manufacturing | Transfers and validations, moves, move lines, quants, lots, scraps, locations, reordering rules, manufacturing orders, bills of materials and work orders |
| Accounting | Journal entries, invoices, bills, lines, payments, bank statements and reconciliation records |
| Contacts and catalog | Contacts and tags, products, variants, categories, price lists, price rules and vendor prices |
| Other operations | POS records, CRM leads, projects, tasks, helpdesk tickets and repair orders |

Changes made through Odoo's ORM on the listed models are recorded in the same transaction as the change. A failed or rolled-back change also rolls back its audit entries. The complete model list is `TRACKED` in `spx_operator_audit/models/activity.py`. Page views, direct SQL, historical changes, technical settings and unlisted models are outside the log. Stored field values are limited to the document label and workflow state. The log also retains operator or cashier names where available.

Integration traffic has its own source. The recognized WooCommerce order bridge is labelled **WooCommerce integration**. Background jobs and external APIs have separate labels. Native POS synchronization uses **Point of Sale** and, where available, the native cashier on the order. A signed-in back-office operator is never assigned to an offline POS sale. Browser-based API clients using the same web session and dataset methods as staff follow the same PIN requirement.

## Owner controls and recovery

Use **Staff Operators** to list staff, reset a PIN, deactivate or reactivate an operator, rotate the owner PIN, or pause the account-wide PIN requirement. Resetting or deactivating an operator locks their existing sessions. Five incorrect attempts lock the relevant PIN for ten minutes.

The module hashes PINs and stores a digest of the native session identifier. It requires a Settings administrator and the owner PIN for configuration after setup. Settings administrators can read the activity log for their allowed companies. The regular interface provides read-only access to audit entries. An infrastructure administrator with database or deployment access retains control of the database. On a shared, unlocked workstation the active name identifies the last person who verified their PIN.

Pausing enforcement releases staff sessions and preserves history. Uninstalling the module removes its tables, including the operator list and audit history. A full database restore also reverts business activity after its backup time.

## Regression tests

Run on a disposable Odoo 19 database with HTTP enabled. Use `odoo-bin -d TEST_DATABASE -i spx_operator_audit --test-tags /spx_operator_audit --stop-after-init`. The suite covers separate sessions, operator switching, PIN revocation, rejected writes, owner controls, integration classification and transaction rollback.

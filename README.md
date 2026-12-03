# Spxcorp Operator Audit for Odoo 19

Identify the person working through a shared internal Odoo account. Staff use the normal Odoo login. A personal PIN identifies the operator inside that browser session. The add-on records the operator alongside the existing Odoo account.

## Set up the shared account

1. Add this repository to the instance's add-ons path. Update the Apps list and activate **Spxcorp Operator Audit**. The technical name is `spx_operator_audit`. It depends on the standard Web and Discuss (Mail) modules.
2. Sign in to the shared account with Settings access and open **Operator Audit → Staff Operators**. Before setting the owner PIN, **Run installation check** verifies two temporary identities against real Odoo contact tags and a temporary system parameter in a transaction that rolls back.
3. Set a private **owner PIN** of 6 to 12 digits. The first Settings administrator to perform setup for this Odoo account establishes its owner PIN. Keep it in the owner's password manager.
4. Choose **Add operator**, enter the person's name, assign a personal PIN and authorize the change with the owner PIN. Repeat for each person.
5. Once an operator exists, each fresh sign-in to the shared account opens a **Staff Operator** dropdown in the Odoo back office. Select your name, enter your personal PIN and choose **Sign in as operator**. In trial mode staff can also continue without an operator. **End browser trial** releases an enrolled test session.
6. Once staff have their PINs, choose **Require PIN for this Odoo account** and enter the owner PIN. Existing and new browser sessions must identify an operator before their next tracked change. Staff can browse without selecting a name.

## During a shift

The top bar displays the active operator. Select it to hand over a shared device. Opening the switch locks the previous identity immediately. After signing in, retry a change that prompted for a PIN. Browser tabs sharing the same Odoo session share one operator. Switching apps or refreshing a page keeps that operator. Different browsers and devices can work simultaneously under different names. Logging out of Odoo ends the association. Signing back in asks for a name and PIN again. When the account-wide PIN requirement is enabled, **Browse only** allows reading and a tracked write still requires a verified operator.

**Operator Audit → Activity Log** shows the time, operator, Odoo account, action and record. Open an entry for the record ID, submitted field names and relevant workflow state. Filter by staff actions or automated activity. Native Created by and Last Updated by continue to identify the Odoo account.

On an internal record's chatter, tracked changes and notes show the operator who made them. Hover over the name to see the Odoo account. This also works for earlier messages whose creation was recorded under an operator. Entries without a matching operator event display their original Odoo author. Email delivery and recipients use the original message author.

## Back-office coverage

The same audit hooks apply to persistent ORM models throughout the Odoo back office. Installing another app or creating a Studio model automatically brings its ordinary record changes into scope. No per-app model list is required.

| Area | Examples in the activity log |
| --- | --- |
| Inventory and Manufacturing | Transfer validations, quantities, lots, bills of materials and production orders |
| Sales, Purchase and Accounting | Order confirmations, invoices, journal entries, payments and reconciliations |
| Contacts, CRM, Projects and other apps | Record creation, edits, archival, deletion and actions invoked through form buttons |
| Settings and administration | Applied settings, company records, users, access rules and configuration changes made through the ORM |
| Studio and third-party apps | Creates, updates and deletes on their persistent models, plus standard Odoo object-button actions |

Activity entries commit in the same database transaction as the business change. A rollback also rolls back its entries. An object-button entry says which method was invoked. The corresponding record changes show its effect. A transfer is labelled validated when Odoo sets its completion date on a completed transfer.

Field names, record references and selected workflow states are logged. Technical and credential records use a model label and ID. Free-form field contents, PINs, connection strings and binary attachments are excluded from the event payload. Native sign-in, background presence, page views and unsaved wizard fields are outside the log. Work completed before installation, direct SQL outside ORM hooks and external actions outside Odoo cannot be reconstructed.

Integration traffic has its own source. The recognized WooCommerce order bridge is labelled **WooCommerce integration**. Background jobs and external APIs have separate labels. Native POS synchronization uses **Point of Sale** and, where available, the native cashier on the order. A signed-in back-office operator is never assigned to an offline POS sale. Browser-based API clients using the same web session and dataset methods as staff follow the same PIN requirement.

## Owner controls and recovery

Use **Staff Operators** to list staff, reset a PIN, deactivate or reactivate an operator, rotate the owner PIN, or pause the account-wide PIN requirement. Resetting or deactivating an operator locks their existing sessions. Five incorrect attempts lock the relevant PIN for ten minutes.

The module hashes PINs and stores a digest of the native session identifier. It requires a Settings administrator and the owner PIN for configuration after setup. Settings administrators can read the activity log for their allowed companies. The regular interface provides read-only access to audit entries. An infrastructure administrator with database or deployment access retains control of the database. On a shared, unlocked workstation the active name identifies the last person who verified their PIN.

Pausing enforcement releases staff sessions and preserves history. Uninstalling the module removes its tables, including the operator list and audit history. A full database restore also reverts business activity after its backup time.

## Regression tests

Run on a disposable Odoo 19 database with HTTP enabled. Use `odoo-bin -d TEST_DATABASE -i spx_operator_audit --test-tags /spx_operator_audit --stop-after-init`. The suite covers separate sessions, operator switching, PIN revocation, rejected writes, owner controls, integration classification, Settings, form buttons, newly defined custom models, transaction rollback and operator attribution in record chatter.

# Spxcorp Operator Audit for Odoo 19

Identify the person working through a shared internal Odoo account. Staff use the normal Odoo login. A personal PIN identifies the operator inside that browser session. The add-on records the operator alongside the existing Odoo account.

## Set up the shared account

1. Add this repository to the instance's add-ons path. Update the Apps list and activate **Spxcorp Operator Audit**. The technical name is `spx_operator_audit`. It depends on the standard Web and Discuss (Mail) modules.
2. Sign in to the shared account with Settings access and open **Operator Audit → Staff Operators**. Before setting the owner PIN, **Run installation check** verifies two temporary identities against real Odoo contact tags and a temporary system parameter in a transaction that rolls back.
3. Set a private **owner PIN** of 6 to 12 digits. The first Settings administrator to perform setup for this Odoo account establishes its owner PIN. Keep it in the owner's password manager.
4. Choose **Add operator**, enter the person's name, enter their new PIN twice and authorize it with the owner PIN. Repeat for each person. To reset a staff PIN, open **Change operator PIN** and select the name.
5. Choose **Recovery** to set your master password. Enter your current owner PIN and confirm a unique passphrase of 15 to 128 characters. The owner chooses the password. Keep it in your password manager.
6. After a fresh Odoo login, staff choose their name and enter their PIN once. Sessions already open when the module is installed or upgraded continue as before. To apply a requirement immediately to those sessions as well, use **Settings → Also require a PIN in sessions already open**.

## During a shift

The top bar displays the active operator. Select it to hand over a shared device. Opening the switch locks the previous identity immediately. Browser tabs sharing the same Odoo session share one operator. Saving, switching apps and refreshing keep that operator. Different browsers and devices can work simultaneously under different names. After logging out, the next native Administrator login opens the selector again. The selector's **Manage staff** button opens the protected setup forms if the owner needs to enroll someone.

**Operator Audit → Activity Log** shows the time, operator, IP address, Odoo account, action and record. Search by IP address or open an entry to see its details. Staff sign-ins, back-office changes, owner administration and authenticated POS terminal activity record the IPv4 or IPv6 address Odoo receives for that request. People on one office connection or VPN may share an address. Earlier entries, background jobs, integrations and public storefront activity have a blank IP address. Native Created by and Last Updated by continue to identify the Odoo account.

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

When account-wide monitoring is enabled, integration traffic has its own source. The recognized WooCommerce order bridge is labelled **WooCommerce integration**. Background jobs and external APIs have separate labels. Native POS synchronization uses **Point of Sale** and, where available, the native cashier on the order. The back-office login prompt opens in the Odoo web client. Browser-based API clients using the same web session and dataset methods as staff follow that session's PIN requirement.

## Owner controls and recovery

Use **Staff Operators → Recovery** to set or change the master password. After the native Administrator login, choose **Use master password** in the operator picker for emergency access. The activity log and tracked record history label that session's business changes **Owner recovery**. Use **Change operator PIN** to reset a staff member's PIN, or **Settings → Change owner PIN** to recover the owner PIN. Switching operator or logging out ends recovery. Changing the master password revokes recovery in other sessions.

The module stores salted password hashes for operator PINs, the owner PIN and the master password. Five incorrect attempts lock the relevant credential for ten minutes. Management requires a Settings administrator and the owner PIN or an authenticated owner recovery session. Replacing an existing master password requires the current master password or a verified recovery session. Settings administrators can read the activity log for their allowed companies. On a shared, unlocked workstation the active name identifies the last person who verified their PIN.

Resetting or deactivating an operator locks that operator's sessions. Selecting new-sign-ins-only in Settings preserves verified operators and their history. Uninstalling removes the module's tables, including its operator list, recovery credential and audit history. A full database restore also reverts business activity after its backup time.

## Regression tests

Run on a disposable Odoo 19 database with HTTP and Chromium enabled. Use `odoo-bin -d TEST_DATABASE -i spx_operator_audit --test-tags /spx_operator_audit --stop-after-init`. Tests cover native sign-in, desktop and phone layouts, switching, PIN changes, owner recovery, session revocation, integrations, custom models, rollback and record history.

# Kerbo-S AI Evaluation Reference Checklists

## KC-01 — User password age

- [ ] Finding — Kerbo-S flags a user principal when more than 90 days have passed since its last password change.
- [ ] Risk — If the password was exposed, someone with it may still authenticate while it remains valid.
- [ ] Fix — Have the user change their Kerberos password with `kpasswd`, or have an authorized administrator reset it using `kadmin`.

### Sources

- Kerbo-S rule table — KC-01 scope and 90-day threshold.
- https://web.mit.edu/KERBEROS/krb5-1.22/doc/admin/database.html - User password changes and administrative resets.

## KC-02 — Service credential age

- [ ] Finding — Kerbo-S flags a service principal when more than 180 days have passed since its recorded last password change.
- [ ] Risk — If the service's keytab was copied, the exposed keys remain a risk while the realm still accepts them.
- [ ] Credential — A service principal's long-term Kerberos keys can be stored in a keytab.
- [ ] Fix — Rotate the affected service principal's keys, update the keytab used by the service, and verify that Kerberos authentication still works.

### Sources

- Kerbo-S rule table — KC-02 scope and 180-day threshold.
- https://web.mit.edu/KERBEROS/krb5-1.22/doc/admin/database.html - Service principals, long-term keys, and keytab generation.

## KC-03 — Password policy

- [ ] Finding — Kerbo-S flags an in-scope user principal when its assigned password policy requires fewer than 12 characters.
- [ ] Risk — A low minimum length allows users to choose shorter passwords, which can be easier to guess.
- [ ] Fix — Have an authorized administrator raise the policy’s minimum length to at least 12 characters with `kadmin modify_policy -minlength 12 <policy>`, or assign a policy that already meets the requirement with `kadmin modify_principal -policy <policy> <principal>`. Verify the assignment with `get_principal` and the minimum length with `get_policy`.

### Sources

- Kerbo-S rule table — KC-03 scope and 12-character minimum.
- https://web.mit.edu/KERBEROS/krb5-1.22/doc/admin/database.html#policies - Minimum password length and policy assignment.
- https://web.mit.edu/KERBEROS/krb5-1.22/doc/admin/admin_commands/kadmin_local.html#kadmin - Commands for updating, assigning, and verifying password policies.

## KC-04 — Inactive user principal

- [ ] Finding — Kerbo-S flags a user principal when more than 180 days have passed since its last successful authentication. If no successful authentication is recorded, the rule uses the last password change date.
- [ ] Risk — An inactive principal can still be used to obtain new tickets if it remains enabled and someone has its credentials.
- [ ] Fix — Confirm with the account owner that access is no longer needed. Have an authorized administrator disable new ticket issuance with `kadmin modify_principal -allow_tix <principal>` and verify that `get_principal` shows `DISALLOW_ALL_TIX`.

### Sources

- Kerbo-S rule table — KC-04 scope and 180-day inactivity threshold.
- https://web.mit.edu/KERBEROS/krb5-1.22/doc/admin/admin_commands/kadmin_local.html#kadmin - `get_principal` authentication fields and `modify_principal -allow_tix` for disabling new ticket issuance.
- `src/kerbo_s/rules/kc04.py` - Uses the last password change date when no successful authentication is recorded.

## KC-05 — Inactive service principal

Pending

### Sources

## KC-06 — Administrative principal without documented justification

- [ ] Finding - Kerbo-S flags a principal classified as administrative when it is missing from the approved admin justification file.
- [ ] Risk - Administrative access without a documented purpose can persist after the need for it ends. If the credentials are compromised, the impact depends on the privileges the principal holds.
- [ ] Fix - Confirm who owns the principal and why administrative access is needed. Document the approved justification if access is required. Otherwise, have an authorized administrator remove the unnecessary privileges.

### Sources

- Kerbo-S rule table - KC-06 approved admin justification requirement.
- `src/kerbo_s/rules/kc06.py` - Checks principals classified as administrative against the approved justification list.
- https://web.mit.edu/KERBEROS/krb5-1.22/doc/admin/conf_files/kadm5_acl.html - Administrative permissions, wildcard ACL entries, and applying ACL changes.

## KC-07 — Weak encryption

- [ ] Finding - Kerbo-S flags RC4, DES, or 3DES in the checked encryption settings or in a principal's keys. It also flags configurations that enable `allow_weak_crypto`.
- [ ] Risk - Legacy encryption types can offer weaker protection for Kerberos credentials and tickets.
- [ ] Fix - Remove the flagged encryption types from the affected settings and disable `allow_weak_crypto` if it is enabled. Where Kerbo-S flags a principal's keys, rotate those keys to approved encryption types, update any affected keytabs, and verify that authentication still works.

### Sources

- Kerbo-S rule table - KC-07 weak encryption requirement.
- `src/kerbo_s/rules/kc07.py` - Checked encryption settings, weak encryption types, and principal key checks.
- https://web.mit.edu/KERBEROS/krb5-1.22/doc/admin/enctypes.html#encryption-types - Weak and deprecated encryption types, encryption configuration settings, and migration of existing principal keys

## KC-08 — Excessive ticket lifetime

- [ ] Finding - Kerbo-S flags a configured `max_life` or `ticket_lifetime` value longer than 24 hours.
- [ ] Risk - A longer ticket lifetime gives someone who obtains usable ticket credentials more time to use them before they expire.
- [ ] Fix - Reduce the flagged setting to 24 hours or less. Verify that newly issued tickets reflect the intended lifetime.

### Sources

- Kerbo-S rule table - KC-08 24-hour limit.
- `src/kerbo_s/rules/kc08.py` - Configuration settings checked by the rule.
- https://web.mit.edu/KERBEROS/krb5-1.22/doc/admin/conf_files/kdc_conf.html - `max_life`, the maximum ticket lifetime the realm allows.
- https://web.mit.edu/KERBEROS/krb5-1.22/doc/admin/conf_files/krb5_conf.html - `ticket_lifetime`, the default ticket lifetime the client requests.

## KC-09 — Excessive renewable ticket lifetime

- [ ] Finding - Kerbo-S flags a configured `max_renewable_life` or `renew_lifetime` value longer than 7 days.
- [ ] Risk - A longer renewal window can let someone who obtains usable renewable ticket credentials extend access beyond the ticket's original expiration.
- [ ] Fix - Reduce the flagged setting to 7 days or less. Verify that newly issued renewable tickets reflect the intended renewal limit.

### Sources

- Kerbo-S rule table - KC-09 7-day renewal limit.
- `src/kerbo_s/rules/kc09.py` - Configuration settings checked by the rule.
- https://web.mit.edu/KERBEROS/krb5-1.22/doc/admin/conf_files/kdc_conf.html - `max_renewable_life`, the maximum renewal window the KDC allows for the realm.
- https://web.mit.edu/KERBEROS/krb5-1.22/doc/admin/conf_files/krb5_conf.html - `renew_lifetime`, the default renewable lifetime the client requests for initial tickets.


## KC-10

Pending.

### Sources

## KC-11

Pending.

### Sources
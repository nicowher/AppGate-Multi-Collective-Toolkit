"""Menu C (tools/credentials_editor.py) in parts.

  rules              field list, hints and checks (the tools' own rules)
  document           open, back up and write credentials.json
  review             the change review (secrets only set / changed / cleared)
  ask                prompts: answer, hidden secret, pick, cancellable form
  pages_ntp          NTP servers level
  pages_allow        allowed-sources levels
  pages_snmp         SNMP users, system info, extra lines
  pages_collectives  collectives table, one collective, effective values, CA import
  login_check        test login (API rights, SSH)
"""

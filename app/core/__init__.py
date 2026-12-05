"""Shared helpers that are not API, SSH, or a menu tool.

  batch         The parallel per-box runner (one worker per box, output held per box)
  checks        IP, host, allowed-source and exclude-token rules
  inventory     Target model, health labels, exclude table (not an API client)
  ntp_model     NTP server list rules (parse, key settings, keyNo range)
  prompts       Controller / credential prompts used by more than one tool
  reports       Run reports, replace backups, redaction
  snmp_hashgen  RFC 3414 localization (step 5)
  snmp_model    SNMP users, views, system info, extra lines; the snmpd.conf builder
  snmp_validate Walk backends (step 8 / menu 2)
  utils         Errors and output, credentials.json loading, prompts
  vendor        Bundled dependencies (vendor/wheels, vendor/site)
"""

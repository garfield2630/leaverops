#!/usr/bin/env bash
# LeaverOps API walkthrough. Set BASE and KEY (admin API key) first.
set -euo pipefail
BASE="${BASE:-http://127.0.0.1:8080}"
KEY="${KEY:?set KEY to an admin API key}"
auth=(-H "Authorization: Bearer $KEY" -H "Content-Type: application/json")

curl -s "$BASE/healthz"; echo
curl -s "${auth[@]}" "$BASE/api/v1/dashboard"; echo
curl -s "${auth[@]}" -X POST "$BASE/api/v1/cases" -d '{
  "person_name":"Alex Example","person_email":"alex@example.com",
  "department":"Engineering","manager":"Sam Manager",
  "departure_type":"resignation","last_day":"2026-12-31","system_ids":[1,2]}'; echo
curl -s "${auth[@]}" "$BASE/api/v1/audit/verify"; echo

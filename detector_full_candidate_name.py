#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import sys
import json
import re
from typing import Any, Dict, Tuple
import pandas as pd
from pathlib import Path

PHONE_RE = re.compile(r'(?<!\d)(\d{10})(?!\d)')
AADHAR_RE = re.compile(r'(?<!\d)(\d{4})[\s-]?(\d{4})[\s-]?(\d{4})(?!\d)')
PASSPORT_RE = re.compile(r'\b([A-Za-z])(\d{7})\b')
UPI_RE = re.compile(r'\b([A-Za-z0-9][A-Za-z0-9.\-_]{1,})@([A-Za-z]{2,})\b')
EMAIL_RE = re.compile(r'\b([A-Za-z0-9._%+\-]{1,64})@([A-Za-z0-9.\-]+\.[A-Za-z]{2,})\b')
IP_RE = re.compile(r'\b((?:\d{1,3}\.){3})(\d{1,3})\b')
PIN_RE = re.compile(r'(?<!\d)\d{6}(?!\d)')
ADDRESS_HINTS = re.compile(r'\b(road|rd|street|st|block|lane|ln|sector|apt|apartment|phase|plot|house|hno|avenue|ave|nagar|marg)\b', re.I)

def _lenient_json_loads(s: str):
    t = s.strip()
    if '{' in t and '}' in t:
        t = t[t.find('{'): t.rfind('}')+1]
    t = re.sub(r'(:\s*)(\d{4}-\d{2}-\d{2})(\s*"?\s*[},])', r'\1"\2"\3', t)
    t = re.sub(r'(:\s*)([A-Za-z_][A-Za-z0-9_\-]*)(\s*"?\s*[},])', r'\1"\2"\3', t)
    t = t.replace('""}', '"}').replace("''}", "'}")
    t = re.sub(r'(:\s*)([A-Za-z_][A-Za-z0-9_\-]*)"}', r'\1"\2"}', t)
    t = t.replace('\"true\"','true').replace('\"false\"','false').replace('\"null\"','null')
    return json.loads(t)

def is_full_name(text: str) -> bool:
    parts = [p for p in re.split(r'[\s,]+', text.strip()) if p]
    return len(parts) >= 2 and all(re.fullmatch(r"[A-Za-z][A-Za-z\-'`]{1,}", p) for p in parts[:2])

def mask_phone(m): return f"{m.group(1)[:2]}XXXXXX{m.group(1)[-2:]}"
def mask_aadhar(m): return f"XXXX XXXX {m.group(3)}"
def mask_passport(m): return f"{m.group(1)}XXXXXXX"

def mask_upi(m):
    user, bank = m.groups()
    if len(user) <= 2:
        masked_user = 'XX'
    elif len(user) <= 4:
        masked_user = user[0] + 'X'*(len(user)-2) + user[-1]
    else:
        masked_user = user[:2] + 'X'*(len(user)-3) + user[-1]
    return f"{masked_user}@{bank}"

def mask_email(text: str):
    def repl(m):
        local, domain = m.groups()
        if len(local) <= 2:
            mlocal = 'XX'
        elif len(local) <= 4:
            mlocal = local[0] + 'X'*(len(local)-2) + local[-1]
        else:
            mlocal = local[:2] + 'X'*(len(local)-3) + local[-1]
        return f"{mlocal}@{domain}"
    return EMAIL_RE.sub(repl, text)

def mask_ip(m): return f"{m.group(1)}XXX"

def mask_name(text: str):
    parts = text.split()
    masked = []
    for p in parts:
        if len(p) <= 1:
            masked.append('X')
        elif len(p) == 2:
            masked.append(p[0] + 'X')
        else:
            masked.append(p[0] + 'X'*(len(p)-2) + p[-1])
    return " ".join(masked)

def redact_free_text(value: str):
    flags = dict(phone=False, aadhar=False, passport=False, upi=False, email=False, ip=False)
    if PHONE_RE.search(value):
        flags['phone'] = True
        value = PHONE_RE.sub(mask_phone, value)
    if AADHAR_RE.search(value):
        flags['aadhar'] = True
        value = AADHAR_RE.sub(mask_aadhar, value)
    if PASSPORT_RE.search(value):
        flags['passport'] = True
        value = PASSPORT_RE.sub(mask_passport, value)
    if UPI_RE.search(value):
        flags['upi'] = True
        value = UPI_RE.sub(mask_upi, value)
    if EMAIL_RE.search(value):
        flags['email'] = True
        value = mask_email(value)
    if IP_RE.search(value):
        flags['ip'] = True
        value = IP_RE.sub(mask_ip, value)
    return value, flags

def detect_and_redact(record: Dict[str, Any]) -> Tuple[Dict[str, Any], bool]:
    standalone_hit = False
    combi_hits = set()
    redacted = {}
    full_name_text = None
    if isinstance(record.get('name'), str) and is_full_name(record['name']):
        full_name_text = record['name']
        combi_hits.add('name')
    elif isinstance(record.get('first_name'), str) and isinstance(record.get('last_name'), str):
        if record['first_name'].strip() and record['last_name'].strip():
            full_name_text = f"{record['first_name'].strip()} {record['last_name'].strip()}"
            combi_hits.add('name')
    if isinstance(record.get('address'), str):
        addr = record['address']
        if ADDRESS_HINTS.search(addr) or PIN_RE.search(addr):
            combi_hits.add('address')
    for key in ['email', 'contact']:
        v = record.get(key)
        if isinstance(v, str) and EMAIL_RE.search(v):
            combi_hits.add('email')
    if isinstance(record.get('ip_address'), str) and IP_RE.search(record['ip_address']):
        combi_hits.add('device_ip')
    if isinstance(record.get('device_id'), str) and len(record['device_id']) >= 12:
        combi_hits.add('device_ip')
    for k, v in record.items():
        if isinstance(v, str):
            if k in ['phone', 'contact'] and PHONE_RE.search(v):
                standalone_hit = True
                v = PHONE_RE.sub(mask_phone, v)
            elif k == 'aadhar' and AADHAR_RE.search(v):
                standalone_hit = True
                v = AADHAR_RE.sub(mask_aadhar, v)
            elif k == 'passport' and PASSPORT_RE.search(v):
                standalone_hit = True
                v = PASSPORT_RE.sub(mask_passport, v)
            elif k == 'upi_id' and UPI_RE.search(v):
                standalone_hit = True
                v = UPI_RE.sub(mask_upi, v)
            elif k == 'email':
                v = mask_email(v)
            elif k == 'ip_address':
                v = IP_RE.sub(mask_ip, v)
            elif k == 'name' and is_full_name(v):
                v = mask_name(v)
            elif k == 'address':
                if ADDRESS_HINTS.search(v) or PIN_RE.search(v):
                    v = re.sub(r'\d', 'X', v)
            else:
                v, flags = redact_free_text(v)
                if any([flags['phone'], flags['aadhar'], flags['passport'], flags['upi']]):
                    standalone_hit = True
            redacted[k] = v
        else:
            redacted[k] = v
    if full_name_text:
        redacted['name'] = mask_name(full_name_text)
    is_pii = bool(standalone_hit or len(combi_hits) >= 2)
    return redacted, is_pii

def process(input_csv: Path, output_csv: Path):
    df = pd.read_csv(input_csv)
    df.columns = [c.strip() for c in df.columns]
    data_col = 'Data_json' if 'Data_json' in df.columns else 'data_json'
    out_rows = []
    for _, row in df.iterrows():
        record_id = row['record_id']
        raw = row[data_col]
        try:
            data = _lenient_json_loads(raw)
        except Exception:
            data = json.loads(raw)
        redacted, is_pii = detect_and_redact(data)
        out_rows.append({
            'record_id': record_id,
            'redacted_data_json': json.dumps(redacted, ensure_ascii=False),
            'is_pii': bool(is_pii)
        })
    out_df = pd.DataFrame(out_rows, columns=['record_id','redacted_data_json','is_pii'])
    out_df.to_csv(output_csv, index=False)

if __name__ == '__main__':
    in_path = Path(sys.argv[1]) if len(sys.argv) > 1 else Path('iscp_pii_dataset.csv')
    out_path = Path('redacted_output_candidate_full_name.csv')
    process(in_path, out_path)
    print(f"Saved -> {out_path}")

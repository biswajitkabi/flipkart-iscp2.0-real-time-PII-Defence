import sys, csv, json, re
from typing import Dict, Any, Tuple, Set
import ipaddress

# ---------- Regexes ----------
RE_PHONE_10 = re.compile(r'(?<!\d)(\d{10})(?!\d)')  
RE_AADHAR = re.compile(r'(?<!\d)(\d{4}\s?\d{4}\s?\d{4})(?!\d)')
RE_PASSPORT = re.compile(r'\b([A-Z][0-9]{7})\b')
RE_UPI = re.compile(r'\b([A-Za-z0-9._\-]{2,})@([a-z]{2,}[a-z0-9]*)\b')
RE_EMAIL = re.compile(r'([A-Za-z0-9._%+\-]+)@([A-Za-z0-9.\-]+\.[A-Za-z]{2,})')
RE_PINCODE = re.compile(r'(?<!\d)(\d{6})(?!\d)')
RE_IPV4 = re.compile(r'\b((?:\d{1,3}\.){3}\d{1,3})\b')

# ---------- Helpers ----------
def is_ipv4_valid(ip: str) -> bool:
    try:
        ipaddress.IPv4Address(ip)
        return True
    except Exception:
        return False

def normalize_json(s: str) -> Dict[str, Any]:
    
    try:
        return json.loads(s)
    except Exception:
        
        try:
            s2 = s.replace("'", '"')
            return json.loads(s2)
        except Exception:
            
            return {"__raw__": s}

def mask_phone(value: str) -> str:
    # keep first 2 and last 2 digits
    digits = re.sub(r'\D', '', value)
    if len(digits) < 4:
        return '[REDACTED_PII]'
    masked = digits[:2] + 'X' * (len(digits)-4) + digits[-2:]
    return masked

def mask_aadhar(value: str) -> str:
    digits = re.sub(r'\D', '', value)
    if len(digits) >= 4:
        return 'X' * (len(digits)-4) + digits[-4:]
    return '[REDACTED_PII]'

def mask_passport(value: str) -> str:
    if len(value) >= 3:
        return value[0] + 'X' * (len(value)-3) + value[-2:]
    return '[REDACTED_PII]'

def mask_upi(local: str, provider: str) -> str:
    keep = local[:2] if len(local) >= 2 else ''
    return f"{keep}{'X'*3}@{provider}"

def mask_email(local: str, domain: str) -> str:
    keep = local[:2] if len(local) >= 2 else local[:1]
    return f"{keep}{'X'*3}@{domain}"

def mask_name(full: str) -> str:
    parts = [p for p in re.split(r'\s+', full.strip()) if p]
    out = []
    for p in parts:
        if len(p) <= 1:
            out.append('X')
        else:
            out.append(p[0] + 'XXX')
    return ' '.join(out)

def mask_ip(ip: str) -> str:
    try:
        segs = ip.split('.')
        if len(segs) == 4:
            segs[-1] = 'xxx'
            return '.'.join(segs)
    except Exception:
        pass
    return '[REDACTED_PII]'

def mask_device(v: str) -> str:
    v = str(v)
    if len(v) <= 5:
        return 'X'*len(v)
    return v[:3] + 'X'*(len(v)-5) + v[-2:]

def has_full_name(name: str) -> bool:
    if not isinstance(name, str):
        return False
    parts = [p for p in re.split(r'\s+', name.strip()) if p]
    return len(parts) >= 2

def physical_address_present(obj: Dict[str, Any]) -> bool:
    addr = str(obj.get('address') or '').strip()
    city = str(obj.get('city') or '').strip()
    state = str(obj.get('state') or '').strip()
    pin_code = str(obj.get('pin_code') or '').strip()
    cond_a = bool(addr) and (bool(city) or bool(state) or RE_PINCODE.search(addr) or pin_code)
    cond_b = bool(city) and bool(RE_PINCODE.search(pin_code or ''))
    cond_c = bool(addr) and bool(pin_code)
    return cond_a or cond_b or cond_c

def collect_flags(obj: Dict[str, Any]) -> Tuple[bool, Set[str], Dict[str, str]]:
    
    has_standalone = False
    combo: Set[str] = set()
    targets: Dict[str, str] = {}

    # ----- Standalone checks -----
    # Phone-like fields
    for k in ['phone', 'contact']:
        v = obj.get(k)
        if v:
            s = str(v)
            # Look for a 10-digit phone 
            if RE_PHONE_10.search(s):
                has_standalone = True
                targets[k] = 'phone'

    # Aadhar
    v = obj.get('aadhar')
    if v and RE_AADHAR.search(str(v)):
        has_standalone = True
        targets['aadhar'] = 'aadhar'

    # Passport
    v = obj.get('passport')
    if v and RE_PASSPORT.search(str(v)):
        has_standalone = True
        targets['passport'] = 'passport'

    # UPI
    v = obj.get('upi_id')
    if v:
        m = RE_UPI.search(str(v))
        if m:
            has_standalone = True
            targets['upi_id'] = 'upi'

    # ----- Combinatorial components -----
    
    name_present = False
    if obj.get('name') and has_full_name(str(obj['name'])):
        name_present = True
        combo.add('name')
    elif obj.get('first_name') and obj.get('last_name'):
        # Treat as full name only if both present and non-empty
        if str(obj['first_name']).strip() and str(obj['last_name']).strip():
            name_present = True
            combo.add('name')

    # Email
    email_present = False
    if obj.get('email') and RE_EMAIL.search(str(obj['email'])):
        email_present = True
        combo.add('email')

    # Physical address
    addr_present = physical_address_present(obj)
    if addr_present:
        combo.add('address')

    # Device/IP (only counts as combinatorial; never standalone)
    device_present = False
    ip_present = False
    if obj.get('device_id'):
        device_present = True
        combo.add('device')
    if obj.get('ip_address'):
        ip_text = str(obj.get('ip_address'))
        m = RE_IPV4.search(ip_text)
        if m and is_ipv4_valid(m.group(1)):
            ip_present = True
            combo.add('device')

    # Decide which combinatorial fields to redact (only if we have >=2 flags)
    if len(combo) >= 2:
        # redact the contributing fields if present & valid
        if name_present:
            if obj.get('name'):
                targets['name'] = 'name'
            if obj.get('first_name'):
                targets['first_name'] = 'name_first'
            if obj.get('last_name'):
                targets['last_name'] = 'name_last'
        if email_present:
            targets['email'] = 'email'
        if addr_present:
            for k in ['address', 'city', 'state', 'pin_code']:
                if obj.get(k) is not None:
                    targets[k] = 'address'
        if device_present and obj.get('device_id'):
            targets['device_id'] = 'device'
        if ip_present and obj.get('ip_address'):
            targets['ip_address'] = 'ip'
    # Else: DO NOT redact combinatorial singles (avoid false positives)

    return has_standalone, combo, targets

def redact_obj(obj: Dict[str, Any], targets: Dict[str, str]) -> Dict[str, Any]:
    out = dict(obj)
    for k, t in targets.items():
        v = out.get(k)
        if v is None:
            continue
        s = str(v)
        if t == 'phone':
            out[k] = mask_phone(s)
        elif t == 'aadhar':
            out[k] = mask_aadhar(s)
        elif t == 'passport':
            out[k] = mask_passport(s)
        elif t == 'upi':
            m = RE_UPI.search(s)
            if m:
                out[k] = mask_upi(m.group(1), m.group(2))
            else:
                out[k] = '[REDACTED_PII]'
        elif t == 'email':
            m = RE_EMAIL.search(s)
            if m:
                out[k] = mask_email(m.group(1), m.group(2))
            else:
                out[k] = '[REDACTED_PII]'
        elif t == 'name':
            out[k] = mask_name(s)
        elif t == 'name_first':
            out[k] = s[0] + 'XXX' if s else ''
        elif t == 'name_last':
            out[k] = s[0] + 'XXX' if s else ''
        elif t == 'address':
            out[k] = '[REDACTED_PII]'
        elif t == 'ip':
            m = RE_IPV4.search(s)
            if m and is_ipv4_valid(m.group(1)):
                out[k] = mask_ip(m.group(1))
            else:
                out[k] = '[REDACTED_PII]'
        elif t == 'device':
            out[k] = mask_device(s)
        else:
            out[k] = '[REDACTED_PII]'
    return out

def main():
    if len(sys.argv) < 2:
        print("Usage: python3 detector_full_candidate_name.py iscp_pii_dataset.csv [--out redacted_output_candidate_full_name.csv]")
        sys.exit(1)
    in_path = sys.argv[1]
    out_path = None
    if len(sys.argv) >= 4 and sys.argv[2] == '--out':
        out_path = sys.argv[3]
    if not out_path:
        out_path = 'redacted_output_candidate_full_name.csv'

    rows_out = []
    with open(in_path, 'r', encoding='utf-8') as f:
        reader = csv.DictReader(f)
        if 'record_id' not in reader.fieldnames or ('Data_json' not in reader.fieldnames and 'data_json' not in reader.fieldnames):
            raise RuntimeError("Input CSV must have columns: record_id, Data_json")
        for row in reader:
            rid = row.get('record_id')
            data_raw = (row.get('Data_json') if 'Data_json' in row else row.get('data_json')) or ''
            obj = normalize_json(data_raw)

            has_standalone, combo, targets = collect_flags(obj)
            is_pii = bool(has_standalone or len(combo) >= 2)

            # Always redact standalone targets, plus combinatorial targets when combo>=2
            redacted = redact_obj(obj, targets)

            redacted_json = json.dumps(redacted, ensure_ascii=False, separators=(',', ':'))

            rows_out.append({'record_id': rid, 'redacted_data_json': redacted_json, 'is_pii': str(is_pii)})

    with open(out_path, 'w', encoding='utf-8', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=['record_id','redacted_data_json','is_pii'])
        writer.writeheader()
        for r in rows_out:
            writer.writerow(r)

    print(f"Wrote {len(rows_out)} rows to {out_path}")

if __name__ == '__main__':
    main()

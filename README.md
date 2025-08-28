# Project Guardian 2.0 — Real-time PII Defense  
**Author:** Biswajit Kabi  

---

## Overview
This repository contains my submission for the **Flipkart ISCP 2.0 CTF Round**.  
It implements a **Real-time PII Detector & Redactor** that identifies Personally Identifiable Information (PII) in JSON records and masks it before persistence, logging, or exposure.

The solution addresses both **standalone PII** (phone, Aadhaar, passport, UPI) and **combinatorial PII** (e.g., name + email, address + pin code).  

---

## Deliverables
- `detector_full_candidate_name.py` — Python script (PII detector & redactor)  
- `redacted_output_candidate_full_name.csv` — Redacted output generated from the provided dataset  
- `DEPLOYMENT_STRATEGY_Guardian2.0.md` — Deployment strategy document (challenge Part 2)  
- `README.md` — Documentation and usage instructions  

> ⚠️ The original dataset `iscp_pii_dataset.csv` is **not included** since it was provided as part of the challenge.  
> Instead, the redacted output proves correctness.

---

## Usage

### Input Format
CSV file with columns:
- `record_id`
- `Data_json` (or `data_json`) → JSON payload with customer/order data

### Output Format
CSV file with columns:
- `record_id`
- `redacted_data_json` → sanitized JSON (PII redacted/masked)
- `is_pii` → `True` if record contains PII, else `False`

---

### Execution Command
```bash
python3 detector_full_candidate_name.py iscp_pii_dataset.csv
Default output file:

Copy code
redacted_output_candidate_full_name.csv
Custom output file:

bash
Copy code
python3 detector_full_candidate_name.py iscp_pii_dataset.csv --out my_output.csv
Detection Logic
Standalone PII (always redacted):

Phone (10 digits) → 98XXXXXX10

Aadhaar (12 digits) → XXXXXXXX9012

Passport (1 letter + 7 digits) → PXXXXX67

UPI ID → abXXX@ybl

Combinatorial PII (redacted only if ≥2 appear in same record):

Full Name (first + last)

Email Address

Physical Address (street + city/state/pincode)

Device ID / IP Address

False Positives (never PII alone):

Email alone

First/last name alone

City/state/pincode alone

order_id, transaction_id, product details

Redaction Examples
Phone → 98XXXXXX10

Aadhaar → XXXXXXXX9012

Email → joXXX@gmail.com

Name → JXXX SXXX

IP → 192.168.1.xxx

Address → [REDACTED_PII]
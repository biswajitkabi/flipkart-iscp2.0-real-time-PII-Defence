# Deployment Strategy — Project Guardian 2.0  
**Author:** Biswajit Kabi  

---

## Goal
Prevent leakage of Personally Identifiable Information (PII) in **real-time** from API requests, responses, and logs, while keeping system latency low and integration simple.

---

## Proposed Deployment Approach

1. **At the API Gateway (Ingress Layer)**  
   - Deploy the PII detector as a **plugin** in NGINX / Envoy / Kong.  
   - This ensures **all external traffic** (incoming & outgoing) is scanned before reaching internal services.  
   - Lightweight regex masking → sub-millisecond latency.  

2. **As a Sidecar Container (Service-to-Service)**  
   - For internal microservices, run the detector as a **sidecar proxy**.  
   - It scans requests and responses between services (east-west traffic).  
   - Easy to integrate without changing application code.  

3. **In the Log Pipeline**  
   - Use a **log forwarder filter** (e.g., Fluent Bit / Logstash plugin).  
   - Ensures PII is redacted **before logs are stored or sent** to monitoring systems.  

---

## Benefits
- **Scalable**: Works at both edge and internal layers.  
- **Low Latency**: Fast regex detection for common PII fields.  
- **No Code Change**: Runs as a plugin or sidecar — developers don’t need to modify apps.  
- **Cost-Effective**: Shared service for logs, plugins for APIs.  

---

## Rollout Plan
1. Start at **API Gateway** (cover external APIs first).  
2. Extend to **sidecars** for high-risk services.  
3. Add **log pipeline redaction** for audit safety.  

---

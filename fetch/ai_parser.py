import json
import asyncio
import re
import os

import httpx
from bs4 import BeautifulSoup
from urllib.parse import urlparse


ENABLE_EMAIL_AI = (os.getenv("ENABLE_EMAIL_AI") or "true").lower() in ("1", "true", "yes")

# --- Ollama configuration ---
def _is_allowed_model_endpoint(url: str) -> bool:
    try:
        u = urlparse(url)
        host = (u.hostname or "").lower()
        if u.scheme not in ("http", "https"):
            return False
        allow_hosts = {"localhost", "127.0.0.1", "ollama"}
        if host in allow_hosts:
            return True
        allowed_remote = {h.strip().lower() for h in (os.getenv("ALLOWED_MODEL_HOSTS", "") or "").split(",") if h.strip()}
        allow_insecure = (os.getenv("ALLOW_INSECURE_MODEL_HOSTS") or "false").lower() in ("1", "true", "yes")
        if host in allowed_remote:
            if u.scheme == "https":
                return True
            return allow_insecure
        return False
    except Exception:
        return False

_env_urls = [u.strip() for u in (os.getenv("OLLAMA_API_URLS") or "").split(",") if u.strip()]
_default_urls = [
    "http://ollama:11434/api/generate",
    "http://localhost:11434/api/generate",
]
OLLAMA_API_URLS = [u for u in (_env_urls or _default_urls) if _is_allowed_model_endpoint(u)]
OLLAMA_MODEL = (os.getenv("OLLAMA_MODEL") or "llama3:8b").strip()

# Limit concurrent AI calls to avoid overloading the local Ollama instance (CPU-only on this host).
_configured_concurrency = int(os.getenv("OLLAMA_CONCURRENCY", "1") or "1")
CONCURRENT_REQUEST_LIMIT = max(1, min(_configured_concurrency, len(OLLAMA_API_URLS) or 1))
_semaphore = asyncio.Semaphore(CONCURRENT_REQUEST_LIMIT)

def clean_html_for_ai(html_body: str) -> str:
    """
    Strips unnecessary tags, attributes, and whitespace from HTML to reduce
    noise and token count for the AI parser, while preserving table/text content.
    """
    if not html_body:
        return ""
    soup = BeautifulSoup(html_body, 'html.parser')

    # Remove tags that are typically irrelevant for order details
    for tag in soup(['script', 'style', 'nav', 'form', 'link', 'meta']):
        tag.decompose()

    # Keep only essential attributes on specific tags
    for tag in soup.find_all(True):
        attrs_to_keep = {}
        if tag.name == 'img' and 'src' in tag.attrs:
            attrs_to_keep['src'] = tag.attrs['src']
        if tag.name == 'a' and 'href' in tag.attrs:
            attrs_to_keep['href'] = tag.attrs['href']
        tag.attrs = attrs_to_keep

    # Collapse whitespace to a single space
    return re.sub(r'\s+', ' ', str(soup)).strip()

async def parse_email_with_ai(html_body: str) -> dict | None:
    """
    Sends cleaned email HTML to a local Ollama model to parse for order details.
    Updated prompt explicitly treats carrier/shipping notifications as valid
    physical-order updates and allows waybill/tracking to serve as order_id.
    """
    if not ENABLE_EMAIL_AI:
        return None
    cleaned_html = clean_html_for_ai(html_body)
    if not cleaned_html:
        print("  [AI Warning] HTML body is empty after cleaning. Skipping.")
        return None

    # REVISED PROMPT: High-Precision Extraction with Relaxed Validation
    prompt = f"""
You are a high-precision extraction engine. Your goal is to find ANY evidence of a commerce transaction or shipment.

**RELAXED VALIDATION RULES:**
1. If the email contains a Tracking Number, Waybill, or Order Number, it IS a physical order. 
2. Do NOT ignore "Services" if they involve a physical delivery (e.g., a courier waybill).
3. If a merchant name is missing, but a shipping carrier (DHL, FedEx, TCS, etc.) is present, use the Carrier as the 'store_name'.

**EXTRACTION GOALS:**
- Locate the Order ID or Tracking ID (check table headers and bold text).
- Extract the numeric total price (strip 'PKR', 'Rs', etc.).
- Identify the status: Is it confirmed, shipped, or delivered?

**RESPONSE REQUIREMENT:**
- Return VALID JSON only.
- If you believe this is NOT a physical order, you must still return `is_physical_order: false` but include a field `"reason": "short explanation"` so I can debug.

**Required JSON Output Format:**
{{
  "is_physical_order": true,
  "order_id": "...",
  "store_name": "...",
  "status": "...",
  "total_price": "...",
  "tracking_id": "...",
  "product_details": [],
  "shop_email": "...",
  "store_logo_url": "...",
  "customer_email": "...",
  "order_date": "...",
  "shipping_fee": "...",
  "order_tax": "...",
  "order_discount": "...",
  "billing_address": "...",
  "shipping_address": "...",
  "tracking_url": "...",
  "view_order_url": "...",
  "order_cancelled_by": null
}}

---
**Email HTML Content:**
```html
{cleaned_html}
```
"""

    if not OLLAMA_API_URLS:
        print("  [AI Warning] No allowed OLLAMA_API_URLS configured; skipping AI parsing.")
        return None

    payload = {
        "model": OLLAMA_MODEL,
        "prompt": prompt,
        "format": "json",
        "stream": False,
        "options": {"temperature": 0.2},
    }

    async with _semaphore:
        for url_to_use in OLLAMA_API_URLS:
            try:
                async with httpx.AsyncClient(timeout=180.0) as client:
                    print(f"  [AI] Sending email to Ollama instance at {url_to_use}...")
                    response = await client.post(url_to_use, json=payload)
                    response.raise_for_status()

                    response_text = response.json().get("response", "{}")
                    cleaned_response_text = re.sub(r'```json\n?|```', '', response_text).strip() or "{}"
                    parsed_content = json.loads(cleaned_response_text)

                    if not parsed_content.get("is_physical_order"):
                        print(f"  [AI] Identified as non-physical. Reason: {parsed_content.get('reason', 'N/A')}")
                        return None

                    if not parsed_content.get("order_id"):
                        print(f"  [AI Warning] AI did not return an order_id from {url_to_use}. Skipping.")
                        return None

                    print(f"  [AI] Successfully parsed response from {url_to_use}.")
                    return parsed_content

            except httpx.HTTPStatusError as e:
                body = e.response.text[:300] if e.response else ""
                print(f"  [AI Error] Ollama returned HTTP {e.response.status_code if e.response else '??'} from {url_to_use}. Body: {body}")
            except httpx.RequestError as e:
                print(f"  [AI Error] Could not connect to Ollama instance at {url_to_use}. Error: {e}")
            except json.JSONDecodeError:
                print(f"  [AI Error] Failed to decode JSON response from Ollama. Raw: {response.text[:500]}")
            except Exception as e:
                print(f"  [AI Error] An unexpected error occurred with instance at {url_to_use}: {e}")

    print("  [AI Warning] All configured Ollama endpoints failed. Skipping AI parsing for this email.")

    return None

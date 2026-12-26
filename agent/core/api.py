import requests
from config.config import SERVER_URL, AGENT_API_KEY
from collectors.queue_manager import add_to_queue


def post(endpoint, json_data, timeout=5):
    base = SERVER_URL.rstrip("/")
    if not endpoint.startswith("http://") and not endpoint.startswith("https://"):
        url = f"{base}{endpoint if endpoint.startswith('/') else '/' + endpoint}"
    else:
        url = endpoint

    headers = {"X-API-Key": AGENT_API_KEY} if AGENT_API_KEY else {}

    try:
        response = requests.post(url, json=json_data, headers=headers, timeout=timeout)
        response.raise_for_status()
        return response.json()
    except requests.HTTPError as err:
        code = err.response.status_code if err.response is not None else None
        if code in (401, 403):
            print(f"[API Auth Error] {code} from {url} — verify AGENT_API_KEY")
            return None
        if code in (400, 422):
            print(f"[API Error] Rejected payload ({code}) at {url}: {err}")
            return None
        print(f"[API Warning] Backend HTTP error ({url}): {err}")
    except Exception as err:
        print(f"[API Warning] Backend communication error ({url}): {err}")

    if "/logs/" in endpoint or "logs" in endpoint:
        add_to_queue({"endpoint": "/logs/", "payload": json_data})

    return None
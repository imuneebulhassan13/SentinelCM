import requests
from config.config import SERVER_URL
from collectors.queue_manager import add_to_queue


def post(endpoint, json_data, timeout=5):
  base = SERVER_URL.rstrip("/")
  if not endpoint.startswith("http://") and not endpoint.startswith("https://"):
    url = f"{base}{endpoint if endpoint.startswith('/') else '/' + endpoint}"
  else:
    url = endpoint

  try:
    response = requests.post(url, json=json_data, timeout=timeout)
    response.raise_for_status()
    return response.json()
  except Exception as err:
    print(f"[API Warning] Backend communication error ({url}): {err}")

    if "/logs/" in endpoint or "logs" in endpoint:
      clean_ep = "/logs/"
      add_to_queue({"endpoint": clean_ep, "payload": json_data})

    return None
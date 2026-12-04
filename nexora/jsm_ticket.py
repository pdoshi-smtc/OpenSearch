import os
import requests
from requests.auth import HTTPBasicAuth
from dotenv import load_dotenv

load_dotenv()

email = os.getenv("JIRA_USER_EMAIL_TICKET")
api_token = os.getenv("JIRA_API_TOKEN_TICKET")
base_url = os.getenv("JIRA_BASE_URL_TICKET")

def to_adf(text):
    """Plain text -> Atlassian Document Format. Jira ignores newlines inside one text node, so each
    blank-line-separated block becomes its own paragraph and single newlines become hard breaks."""
    content = []
    for block in text.replace("\r\n", "\n").split("\n\n"):
        lines = [ln for ln in block.split("\n")]
        if not "".join(lines).strip():
            continue
        if all(ln.startswith("- ") for ln in lines if ln.strip()):
            # "- item" lines -> a Jira bullet list (no blank lines between the points)
            content.append({"type": "bulletList", "content": [
                {"type": "listItem", "content": [{"type": "paragraph",
                                                  "content": [{"type": "text", "text": ln[2:].strip()}]}]}
                for ln in lines if ln.strip()]})
            continue
        para = []
        for i, line in enumerate(lines):
            if i:
                para.append({"type": "hardBreak"})
            if line:
                para.append({"type": "text", "text": line})
        content.append({"type": "paragraph", "content": para})
    return {"type": "doc", "version": 1, "content": content or [{"type": "paragraph", "content": []}]}


def create_jsm_ticket(summary, description):
    url = f"{base_url}/rest/api/3/issue"

    headers = {
        "Accept": "application/json",
        "Content-Type": "application/json"
    }

    cleaned_description = description.replace("**", "")

    payload = {
        "fields": {
            "project": {"key": "GNOC"},
            "summary": summary,
            "issuetype": {"name": "Incident"},
            "description": to_adf(cleaned_description),
        }
    }

    response = requests.post(
        url,
        headers=headers,
        auth=HTTPBasicAuth(email, api_token),
        json=payload
    )

    return response.status_code, response.text